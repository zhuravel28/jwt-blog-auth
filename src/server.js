const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const fs = require("fs");
const path = require("path");
const { v4: uuidv4 } = require("uuid");

const app = express();
const PORT = process.env.PORT || 3000;

const ACCESS_SECRET = process.env.ACCESS_SECRET || "access_secret_dev";
const REFRESH_SECRET = process.env.REFRESH_SECRET || "refresh_secret_dev";

const DB_PATH = path.join(__dirname, "..", "data", "database.json");

app.use(express.json());

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: {
        error: "Too many login attempts. Try again later."
    }
});

function readDatabase() {
    if (!fs.existsSync(DB_PATH)) {
        fs.writeFileSync(DB_PATH, JSON.stringify({ users: [], refreshTokens: [] }, null, 2));
    }

    const data = fs.readFileSync(DB_PATH, "utf-8");
    return JSON.parse(data);
}

function writeDatabase(data) {
    fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}

function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPassword(password) {
    if (!password || password.length < 8) {
        return false;
    }

    const hasUpperCase = /[A-Z]/.test(password);
    const hasLowerCase = /[a-z]/.test(password);
    const hasDigit = /\d/.test(password);

    return hasUpperCase && hasLowerCase && hasDigit;
}

function createAccessToken(user) {
    return jwt.sign(
        {
            id: user.id,
            email: user.email,
            role: user.role
        },
        ACCESS_SECRET,
        { expiresIn: "15m" }
    );
}

function createRefreshToken(user) {
    return jwt.sign(
        {
            id: user.id,
            tokenId: uuidv4()
        },
        REFRESH_SECRET,
        { expiresIn: "7d" }
    );
}

function removePassword(user) {
    const { passwordHash, ...safeUser } = user;
    return safeUser;
}

function authMiddleware(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Authorization Bearer token is required" });
    }

    const token = authHeader.split(" ")[1];

    try {
        const payload = jwt.verify(token, ACCESS_SECRET);
        req.user = payload;
        next();
    } catch (error) {
        return res.status(401).json({ error: "Invalid or expired access token" });
    }
}

function requireAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({ error: "Admin role is required" });
    }

    next();
}

app.get("/", (req, res) => {
    res.json({
        message: "JWT Blog Auth API",
        endpoints: [
            "POST /auth/register",
            "POST /auth/login",
            "POST /auth/refresh",
            "POST /auth/logout",
            "GET /auth/me",
            "PUT /auth/profile",
            "POST /auth/change-password",
            "GET /admin/users"
        ]
    });
});

app.post("/auth/register", async (req, res) => {
    const { email, password, role, bio, avatarUrl } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: "Email and password are required" });
    }

    if (!isValidEmail(email)) {
        return res.status(400).json({ error: "Invalid email format" });
    }

    if (!isValidPassword(password)) {
        return res.status(400).json({
            error: "Password must be at least 8 characters and contain 1 uppercase letter, 1 lowercase letter and 1 digit"
        });
    }

    const allowedRoles = ["author", "reader", "admin"];
    const userRole = role || "reader";

    if (!allowedRoles.includes(userRole)) {
        return res.status(400).json({ error: "Role must be author, reader or admin" });
    }

    const db = readDatabase();

    const existingUser = db.users.find((user) => user.email === email);

    if (existingUser) {
        return res.status(409).json({ error: "User already exists" });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const newUser = {
        id: uuidv4(),
        email,
        passwordHash,
        role: userRole,
        bio: bio || "",
        avatarUrl: avatarUrl || "",
        createdAt: new Date().toISOString()
    };

    db.users.push(newUser);
    writeDatabase(db);

    res.status(201).json({
        message: "User registered successfully",
        user: removePassword(newUser)
    });
});

app.post("/auth/login", loginLimiter, async (req, res) => {
    const { email, password } = req.body;

    const db = readDatabase();
    const user = db.users.find((item) => item.email === email);

    if (!user) {
        return res.status(401).json({ error: "Invalid email or password" });
    }

    const isPasswordCorrect = await bcrypt.compare(password, user.passwordHash);

    if (!isPasswordCorrect) {
        return res.status(401).json({ error: "Invalid email or password" });
    }

    const accessToken = createAccessToken(user);
    const refreshToken = createRefreshToken(user);

    db.refreshTokens.push({
        token: refreshToken,
        userId: user.id,
        createdAt: new Date().toISOString()
    });

    writeDatabase(db);

    res.json({
        message: "Login successful",
        accessToken,
        refreshToken
    });
});

app.post("/auth/refresh", (req, res) => {
    const { refreshToken } = req.body;

    if (!refreshToken) {
        return res.status(400).json({ error: "Refresh token is required" });
    }

    const db = readDatabase();
    const storedToken = db.refreshTokens.find((item) => item.token === refreshToken);

    if (!storedToken) {
        return res.status(401).json({ error: "Refresh token is invalid or logged out" });
    }

    try {
        const payload = jwt.verify(refreshToken, REFRESH_SECRET);
        const user = db.users.find((item) => item.id === payload.id);

        if (!user) {
            return res.status(401).json({ error: "User not found" });
        }

        const newAccessToken = createAccessToken(user);

        res.json({
            accessToken: newAccessToken
        });
    } catch (error) {
        return res.status(401).json({ error: "Refresh token is invalid or expired" });
    }
});

app.post("/auth/logout", (req, res) => {
    const { refreshToken } = req.body;

    if (!refreshToken) {
        return res.status(400).json({ error: "Refresh token is required" });
    }

    const db = readDatabase();
    db.refreshTokens = db.refreshTokens.filter((item) => item.token !== refreshToken);
    writeDatabase(db);

    res.json({ message: "Logout successful" });
});

app.get("/auth/me", authMiddleware, (req, res) => {
    const db = readDatabase();
    const user = db.users.find((item) => item.id === req.user.id);

    if (!user) {
        return res.status(404).json({ error: "User not found" });
    }

    res.json({
        user: removePassword(user)
    });
});

app.put("/auth/profile", authMiddleware, (req, res) => {
    const { bio, avatarUrl } = req.body;

    const db = readDatabase();
    const user = db.users.find((item) => item.id === req.user.id);

    if (!user) {
        return res.status(404).json({ error: "User not found" });
    }

    if (bio !== undefined) {
        user.bio = bio;
    }

    if (avatarUrl !== undefined) {
        user.avatarUrl = avatarUrl;
    }

    writeDatabase(db);

    res.json({
        message: "Profile updated",
        user: removePassword(user)
    });
});

app.post("/auth/change-password", authMiddleware, async (req, res) => {
    const { oldPassword, newPassword } = req.body;

    if (!oldPassword || !newPassword) {
        return res.status(400).json({ error: "Old password and new password are required" });
    }

    if (!isValidPassword(newPassword)) {
        return res.status(400).json({
            error: "New password must be at least 8 characters and contain 1 uppercase letter, 1 lowercase letter and 1 digit"
        });
    }

    const db = readDatabase();
    const user = db.users.find((item) => item.id === req.user.id);

    if (!user) {
        return res.status(404).json({ error: "User not found" });
    }

    const isOldPasswordCorrect = await bcrypt.compare(oldPassword, user.passwordHash);

    if (!isOldPasswordCorrect) {
        return res.status(401).json({ error: "Old password is incorrect" });
    }

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    writeDatabase(db);

    res.json({ message: "Password changed successfully" });
});

app.get("/admin/users", authMiddleware, requireAdmin, (req, res) => {
    const db = readDatabase();

    res.json({
        users: db.users.map(removePassword)
    });
});

app.listen(PORT, () => {
    console.log(`JWT auth API is running on port ${PORT}`);
});