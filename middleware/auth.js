// middleware/auth.js
const jwt = require("jsonwebtoken");

module.exports = function (requiredRole) {
    return (req, res, next) => {
        const token = req.cookies.token || req.headers.authorization?.split(" ")[1];

        if (!token) {
            return res.status(401).json({ error: "Access denied. No token provided." });
        }

        try {
            const decoded = jwt.verify(token, "SECRET_KEY");
            req.user = decoded;

            if (requiredRole && decoded.role !== requiredRole) {
                return res.status(403).json({ error: "Forbidden: You do not have access" });
            }

            next();
        } catch (err) {
            res.status(400).json({ error: "Invalid token" });
        }
    };
};
