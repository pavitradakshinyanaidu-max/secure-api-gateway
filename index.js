const express = require("express");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");

const app = express();
const SECRET = "mysecretkey";

app.use(express.json());

/* 🚦 RATE LIMIT (PLACE HERE) */
const limiter = rateLimit({
    windowMs: 60 * 1000, // 1 minute
    max: 5,
    message: "Too many requests, try again later!"
});
app.use(limiter);

/* ---------------- BASIC ROUTE ---------------- */
app.get("/", (req, res) => {
    res.send("API Running 🚀");
});

/* ---------------- LOGIN ---------------- */
app.post("/login", (req, res) => {
    const username = req.body.username;

    if (!username) {
        return res.status(400).json({ error: "Username required" });
    }

    const token = jwt.sign({ name: username }, SECRET, { expiresIn: "1h" });
    res.json({ token });
});

/* ---------------- AUTH MIDDLEWARE ---------------- */
function authenticateToken(req, res, next) {
    const authHeader = req.headers["authorization"];
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) return res.sendStatus(401);

    jwt.verify(token, SECRET, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
}

/* ---------------- SECURE ROUTE ---------------- */
app.get("/secure-data", authenticateToken, (req, res) => {
    res.json({
        message: "Protected data accessed 🔐",
        user: req.user
    });
});

/* ---------------- INPUT VALIDATION ---------------- */
app.post("/submit", (req, res) => {
    const { name } = req.body;

    if (!name || name.length < 3) {
        return res.status(400).json({
            error: "Name must be at least 3 characters"
        });
    }

    res.json({
        message: "Valid input received ✅"
    });
});

/* ---------------- START SERVER ---------------- */
app.listen(3000, () => {
    console.log("Server started on port 3000");
});