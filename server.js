const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");


const app = express();
const mailTransporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
        user: process.env.GMAIL_USER,
        pass: process.env.GMAIL_APP_PASSWORD
    }
});
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "1mb" }));app.get("/app", (req, res) => {
    res.sendFile(path.join(__dirname, "6_CONNECTED.html"));
});

const dbPath = path.join(__dirname, "nehari_sante_test.db");
const db = new sqlite3.Database(dbPath);

const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
    console.error("ERROR: JWT_SECRET must contain at least 32 characters.");
    process.exit(1);
}


async function sendVerificationEmail(email, code, language) {
    let subject;
    let message;
    if (language === "ar") {
        subject = "\u0631\u0645\u0632 \u062a\u0623\u0643\u064a\u062f \u0627\u0644\u0628\u0631\u064a\u062f \u0627\u0644\u0625\u0644\u0643\u062a\u0631\u0648\u0646\u064a - NEHARI SANTE";
        message = "\u0631\u0645\u0632 \u062a\u0623\u0643\u064a\u062f \u0628\u0631\u064a\u062f\u0643 \u0627\u0644\u0625\u0644\u0643\u062a\u0631\u0648\u0646\u064a \u0647\u0648: " + code +
            "\n\u0647\u0630\u0627 \u0627\u0644\u0631\u0645\u0632 \u0645\u062e\u0635\u0635 \u0644\u062a\u0623\u0643\u064a\u062f \u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u0639\u064a\u0627\u062f\u0629.";
    } else if (language === "fr") {
        subject = "Code de verification - NEHARI SANTE";
        message = "Votre code de verification est : " + code +
            "\nCe code sert a confirmer l'inscription de votre clinique.";
    } else {
        subject = "Email verification code - NEHARI SANTE";
        message = "Your verification code is: " + code +
            "\nThis code confirms your clinic registration.";
    }
    await mailTransporter.sendMail({
        from: process.env.GMAIL_USER,
        to: email,
        subject: subject,
        text: message
    });
}
/* ---------------- Database helpers ---------------- */

function run(sql, params) {
    return new Promise((resolve, reject) => {
        db.run(sql, params || [], function (err) {
            if (err) return reject(err);
            resolve({ lastID: this.lastID, changes: this.changes });
        });
    });
}

function get(sql, params) {
    return new Promise((resolve, reject) => {
        db.get(sql, params || [], (err, row) => {
            if (err) return reject(err);
            resolve(row);
        });
    });
}

function all(sql, params) {
    return new Promise((resolve, reject) => {
        db.all(sql, params || [], (err, rows) => {
            if (err) return reject(err);
            resolve(rows);
        });
    });
}

async function ensureColumn(table, column, definition) {
    const columns = await all("PRAGMA table_info(" + table + ")");
    const exists = columns.some(item => item.name === column);

    if (!exists) {
        await run(
            "ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition
        );
    }
}

/* ---------------- Database initialization ---------------- */

async function initializeDatabase() {
    await run("PRAGMA foreign_keys = ON");

    await run(`
        CREATE TABLE IF NOT EXISTS clinics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            clinic_name TEXT NOT NULL,
            clinic_code TEXT NOT NULL UNIQUE,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await run(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            clinic_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (clinic_id) REFERENCES clinics(id),
            UNIQUE (clinic_id, username)
        )
    `);

    await run(`
        CREATE TABLE IF NOT EXISTS global_admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await ensureColumn("clinics", "status", "TEXT NOT NULL DEFAULT 'active'");
    await ensureColumn("clinics", "license_expires_at", "TEXT");

    await ensureColumn("users", "status", "TEXT NOT NULL DEFAULT 'active'");

    const admins = await get(
        "SELECT COUNT(*) AS total FROM global_admins"
    );

    if (admins.total === 0) {
        const username = process.env.BOOTSTRAP_ADMIN_USERNAME;
        const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;

        if (!username || !password || password.length < 12) {
            throw new Error(
                "First setup requires BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD (minimum 12 characters)."
            );
        }

        const hash = await bcrypt.hash(password, 12);

        await run(
            "INSERT INTO global_admins (username, password_hash) VALUES (?, ?)",
            [username.trim(), hash]
        );

        console.log("Initial global administrator created.");
    }

    await ensureColumn("clinics", "official_id", "TEXT");
    await ensureColumn("clinics", "email", "TEXT");
    await ensureColumn("clinics", "trial_started_at", "TEXT");
    await ensureColumn("clinics", "trial_expires_at", "TEXT");
    await ensureColumn("clinics", "trial_notice_until", "TEXT");
    await run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_clinics_official_id_unique ON clinics(official_id)`);
    await run(`
        CREATE TABLE IF NOT EXISTS pending_clinic_registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            clinic_name TEXT NOT NULL,
            official_id TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            verification_code_hash TEXT NOT NULL,
            language TEXT NOT NULL DEFAULT 'en',
            expires_at TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    `);    console.log("Database initialized successfully.");
}

/* ---------------- Authentication ---------------- */

function createToken(payload) {
    return jwt.sign(payload, JWT_SECRET, { expiresIn: "8h" });
}

function authenticate(req, res, next) {
    const header = req.headers.authorization || "";
    const parts = header.split(" ");

    if (parts.length !== 2 || parts[0] !== "Bearer") {
        return res.status(401).json({
            success: false,
            message: "Authentication required."
        });
    }

    jwt.verify(parts[1], JWT_SECRET, (err, decoded) => {
        if (err) {
            return res.status(401).json({
                success: false,
                message: "Invalid or expired session."
            });
        }

        req.auth = decoded;
        next();
    });
}

function requireGlobalAdmin(req, res, next) {
    if (!req.auth || req.auth.type !== "global_admin") {
        return res.status(403).json({
            success: false,
            message: "Global administrator permission required."
        });
    }

    next();
}


function getTrialStatus(clinic) {
    const now = Date.now();
    if (clinic.trial_expires_at) {
        const expires = new Date(clinic.trial_expires_at).getTime();
        const locks = new Date(clinic.trial_notice_until).getTime();
        if (!Number.isFinite(expires) || !Number.isFinite(locks)) {
            return { status: "invalid", allowed: false, message: "Trial dates are invalid. Contact logiciel131@gmail.com." };
        }
        if (now <= expires) return { status: "active", allowed: true, expires_at: clinic.trial_expires_at };
        if (now <= locks) {
            return { status: "grace", allowed: true, expires_at: clinic.trial_expires_at,
                locks_at: clinic.trial_notice_until,
                message: "Your 15-day trial has ended. You have 24 hours to contact logiciel131@gmail.com." };
        }
        return { status: "locked", allowed: false, expires_at: clinic.trial_expires_at,
            locks_at: clinic.trial_notice_until,
            message: "Trial period and 24-hour grace period have ended. Contact logiciel131@gmail.com." };
    }
    if (clinic.license_expires_at &&
        new Date(clinic.license_expires_at + "T23:59:59").getTime() < now) {
        return { status: "locked", allowed: false, message: "Clinic license has expired." };
    }
    return { status: "active", allowed: true };
}
async function requireClinicUser(req, res, next) {
    if (!req.auth || req.auth.type !== "clinic_user" || !req.auth.clinic_id) {
        return res.status(403).json({ success: false, message: "Clinic account required." });
    }
    try {
        const clinic = await get(
            "SELECT id, status, license_expires_at, trial_expires_at, trial_notice_until FROM clinics WHERE id = ?",
            [req.auth.clinic_id]
        );
        if (!clinic || clinic.status !== "active") {
            return res.status(403).json({ success: false, message: "Clinic account is inactive." });
        }
        const trial = getTrialStatus(clinic);
        if (!trial.allowed) {
            return res.status(403).json({ success: false, trial_status: trial.status, message: trial.message });
        }
        req.clinicId = req.auth.clinic_id;
        req.trial = trial;
        next();
    } catch (err) {
        console.error("Clinic access check error:", err.message);
        return res.status(500).json({ success: false, message: "Could not verify clinic access." });
    }
}
/* ---------------- General routes ---------------- */

app.get("/", (req, res) => {
    res.json({
        application: "NEHARI SANTE",
        server: "running",
        mode: "TEST ONLY"
    });
});

app.get("/api/health", async (req, res) => {
    try {
        const result = await get("SELECT 1 AS test");

        res.json({
            status: "OK",
            database: "connected",
            test: result.test
        });
    } catch (err) {
        res.status(500).json({ status: "error" });
    }
});

/* ---------------- Login ---------------- */

app.post("/api/register", async (req, res) => {
    try {
        const b = req.body || {};
        const name = String(b.clinic_name || "").trim();
        const official = String(b.official_id || "").trim();
        const email = String(b.email || "").trim().toLowerCase();
        const username = String(b.username || "").trim();
        const password = String(b.password || "");
        const language = ["ar","fr","en"].includes(b.language) ? b.language : "en";
        if (!name || !official || !email || !username || password.length < 8) {
            return res.status(400).json({success:false,message:"Please complete all fields. Password must contain at least 8 characters."});
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return res.status(400).json({success:false,message:"Invalid email address."});
        }
        if (await get("SELECT id FROM clinics WHERE official_id = ?", [official])) {
            return res.status(409).json({success:false,message:"This clinic has already used its trial."});
        }
        const code = String((require("crypto").randomBytes(4).readUInt32BE(0) % 900000) + 100000);
        const passwordHash = await bcrypt.hash(password, 10);
        const codeHash = await bcrypt.hash(code, 10);
        const expires = new Date(Date.now() + 15 * 60 * 1000).toISOString();
        await run("INSERT OR REPLACE INTO pending_clinic_registrations (clinic_name,official_id,email,username,password_hash,verification_code_hash,language,expires_at) VALUES (?,?,?,?,?,?,?,?)",
            [name,official,email,username,passwordHash,codeHash,language,expires]);
        try {
            await sendVerificationEmail(email, code, language);
        } catch (mailError) {
            await run("DELETE FROM pending_clinic_registrations WHERE official_id = ?", [official]);
            throw mailError;
        }
        res.json({success:true,message:"Verification code sent to your email."});
    } catch (err) {
        console.error("Registration error:", err.message);
        res.status(500).json({success:false,message:"Registration could not be started."});
    }
});
app.post("/api/verify-registration", async (req, res) => {
    try {
        const official = String(req.body.official_id || "").trim();
        const code = String(req.body.code || "").trim();
        if (!official || !code) return res.status(400).json({success:false,message:"Official ID and verification code are required."});
        const pending = await get("SELECT * FROM pending_clinic_registrations WHERE official_id = ?", [official]);
        if (!pending || new Date(pending.expires_at) < new Date()) {
            return res.status(400).json({success:false,message:"Registration expired. Please register again."});
        }
        if (!(await bcrypt.compare(code, pending.verification_code_hash))) {
            return res.status(400).json({success:false,message:"Incorrect verification code."});
        }
        if (await get("SELECT id FROM clinics WHERE official_id = ?", [official])) {
            await run("DELETE FROM pending_clinic_registrations WHERE official_id = ?", [official]);
            return res.status(409).json({success:false,message:"This clinic has already been registered."});
        }
        const now = new Date();
        const started = now.toISOString();
        const expiry = new Date(now.getTime() + 15 * 86400000);
        const expiryDate = expiry.toISOString().slice(0,10);
        const noticeUntil = new Date(expiry.getTime() + 86400000).toISOString();
        const clinicCode = "NH" + require("crypto").randomBytes(5).toString("hex").toUpperCase();
        const clinic = await run(
            "INSERT INTO clinics (clinic_name,clinic_code,official_id,email,status,license_expires_at,trial_started_at,trial_expires_at,trial_notice_until) VALUES (?,?,?,?,'active',?,?,?,?)",
            [pending.clinic_name,clinicCode,official,pending.email,expiryDate,started,expiry.toISOString(),noticeUntil]
        );
        await run(
            "INSERT INTO users (clinic_id,username,password_hash,role,status) VALUES (?,?,?,'clinic_admin','active')",
            [clinic.lastID,pending.username,pending.password_hash]
        );
        await run("DELETE FROM pending_clinic_registrations WHERE official_id = ?", [official]);
        res.json({success:true,message:"Clinic registered successfully.",clinic_code:clinicCode,trial_days:15});
    } catch (err) {
        console.error("Verification error:", err.message);
        res.status(500).json({success:false,message:"Verification could not be completed."});
    }
});app.post("/api/login", async (req, res) => {
    try {
        const accountType = String(req.body.account_type || "");
        const username = String(req.body.username || "").trim();
        const password = String(req.body.password || "");

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: "Username and password are required."
            });
        }

        if (accountType === "global_admin") {
            const admin = await get(
                "SELECT id, username, password_hash FROM global_admins WHERE username = ?",
                [username]
            );

            if (!admin || !(await bcrypt.compare(password, admin.password_hash))) {
                return res.status(401).json({
                    success: false,
                    message: "Invalid login details."
                });
            }

            const token = createToken({
                id: admin.id,
                username: admin.username,
                type: "global_admin"
            });

            return res.json({
                success: true,
                token: token,
                account_type: "global_admin",
                username: admin.username
            });
        }

        if (accountType === "clinic_user") {
            const clinicCode = String(req.body.clinic_code || "")
                .trim()
                .toUpperCase();

            if (!clinicCode) {
                return res.status(400).json({
                    success: false,
                    message: "Clinic code is required."
                });
            }

            const user = await get(`
                SELECT
                    users.id,
                    users.username,
                    users.password_hash,
                    users.role,
                    users.status AS user_status,
                    clinics.id AS clinic_id,
                    clinics.clinic_name,
                    clinics.status AS clinic_status,
                    clinics.license_expires_at,
                    clinics.trial_expires_at,
                    clinics.trial_notice_until
                FROM users
                INNER JOIN clinics ON clinics.id = users.clinic_id
                WHERE clinics.clinic_code = ? AND users.username = ?
            `, [clinicCode, username]);

            if (!user || !(await bcrypt.compare(password, user.password_hash))) {
                return res.status(401).json({
                    success: false,
                    message: "Invalid login details."
                });
            }

            if (user.user_status !== "active" || user.clinic_status !== "active") {
                return res.status(403).json({
                    success: false,
                    message: "This account or clinic is inactive."
                });
            }

            const trial = getTrialStatus(user);
            if (!trial.allowed) {
                return res.status(403).json({
                    success: false,
                    trial_status: trial.status,
                    message: trial.message
                });
            }

            const token = createToken({
                id: user.id,
                username: user.username,
                role: user.role,
                type: "clinic_user",
                clinic_id: user.clinic_id
            });

            return res.json({
                success: true,
                token: token,
                account_type: "clinic_user",
                clinic_id: user.clinic_id,
                clinic_name: user.clinic_name,
                username: user.username,
                role: user.role
            });
        }

        res.status(400).json({
            success: false,
            message: "Invalid account type."
        });

    } catch (err) {
        console.error("Login error:", err.message);
        res.status(500).json({
            success: false,
            message: "Server error."
        });
    }
});

/* ---------------- Current account ---------------- */

app.get("/api/me", authenticate, (req, res) => {
    res.json({
        success: true,
        account: req.auth
    });
});

/* ---------------- Global administrator: clinics ---------------- */

app.post(
    "/api/clinics",
    authenticate,
    requireGlobalAdmin,
    async (req, res) => {
        try {
            const clinicName = String(req.body.clinic_name || "").trim();
            const clinicCode = String(req.body.clinic_code || "")
                .trim()
                .toUpperCase();
            const ownerUsername = String(req.body.owner_username || "").trim();
            const ownerPassword = String(req.body.owner_password || "");
            const licenseExpiresAt = String(req.body.license_expires_at || "").trim();

            if (
                !clinicName ||
                !clinicCode ||
                !ownerUsername ||
                ownerPassword.length < 12 ||
                !/^\d{4}-\d{2}-\d{2}$/.test(licenseExpiresAt)
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Provide clinic name, clinic code, owner username, a password of at least 12 characters, and license expiry date (YYYY-MM-DD)."
                });
            }

            const passwordHash = await bcrypt.hash(ownerPassword, 12);

            const clinicResult = await run(
                `INSERT INTO clinics
                 (clinic_name, clinic_code, status, license_expires_at)
                 VALUES (?, ?, 'active', ?)`,
                [clinicName, clinicCode, licenseExpiresAt]
            );

            try {
                await run(
                    `INSERT INTO users
                     (clinic_id, username, password_hash, role, status)
                     VALUES (?, ?, ?, 'clinic_admin', 'active')`,
                    [clinicResult.lastID, ownerUsername, passwordHash]
                );
            } catch (userError) {
                await run("DELETE FROM clinics WHERE id = ?", [clinicResult.lastID]);
                throw userError;
            }

            res.status(201).json({
                success: true,
                clinic_id: clinicResult.lastID,
                clinic_name: clinicName,
                clinic_code: clinicCode,
                owner_username: ownerUsername,
                license_expires_at: licenseExpiresAt
            });

        } catch (err) {
            console.error("Create clinic error:", err.message);
            res.status(409).json({
                success: false,
                message: "Could not create clinic. Check for duplicate clinic code or username."
            });
        }
    }
);

app.get(
    "/api/clinics",
    authenticate,
    requireGlobalAdmin,
    async (req, res) => {
        try {
            const clinics = await all(`
                SELECT
                    id,
                    clinic_name,
                    clinic_code,
                    status,
                    license_expires_at,
                    created_at
                FROM clinics
                ORDER BY id
            `);

            res.json({ clinics: clinics });

        } catch (err) {
            res.status(500).json({
                success: false,
                message: "Could not retrieve clinics."
            });
        }
    }
);

/* ---------------- Example tenant-protected endpoint ---------------- */

app.get(
    "/api/clinic/profile",
    authenticate,
    requireClinicUser,
    async (req, res) => {
        try {
            const clinic = await get(
                `SELECT id, clinic_name, clinic_code, status, license_expires_at
                 FROM clinics WHERE id = ?`,
                [req.clinicId]
            );

            if (!clinic) {
                return res.status(404).json({
                    success: false,
                    message: "Clinic not found."
                });
            }

            res.json({
                success: true,
                clinic: clinic
            });

        } catch (err) {
            res.status(500).json({
                success: false,
                message: "Could not retrieve clinic profile."
            });
        }
    }
);

/* ---------------- Error handling ---------------- */

app.use((err, req, res, next) => {
    console.error("Server error:", err.message);
    res.status(500).json({
        success: false,
        message: "Internal server error."
    });
});

/* ---------------- Start server ---------------- */

initializeDatabase()
    .then(() => {
        app.listen(PORT, "0.0.0.0", () => {
            console.log("NEHARI SANTE server running at http://127.0.0.1:" + PORT);
            console.log("Database path: " + dbPath);
            console.log("Mode: LOCAL TEST ONLY");
        });
    })
    .catch(err => {
        console.error("Database initialization failed:", err.message);
        process.exit(1);
    });
