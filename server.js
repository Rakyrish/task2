const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const users = require('./users');
const auth = require('./middleware/auth');

const app = express();
const port = 3000;

app.use(cors({
    origin: "http://localhost:5173",
    credentials: true
}));

app.use(express.json());
app.use(cookieParser());


app.post('/signup', async (req, res) => {
    const { name, email, password, role } = req.body;

    const existingUser = users.find(u => u.email === email);
    if (existingUser) return res.status(400).json({ error: "User already exists" });

    const hash = await bcrypt.hash(password, 10);

    const newUser = {
        id: users.length + 1,
        name,
        email,
        password: hash,
        role: role || "user"
    };

    users.push(newUser);

    res.status(201).json({ message: "Signup successful" });
});


app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    const user = users.find(u => u.email === email);
    if (!user) return res.status(400).json({ error: "Invalid email or password" });

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: "Invalid email or password" });

    const token = jwt.sign(
        { id: user.id, role: user.role },
        "SECRET_KEY",
        { expiresIn: "1h" }
    );

    
    res.cookie("token", token, { httpOnly: true })
       .json({ message: "Login successful", token });
});


app.get('/profile', auth(), (req, res) => {
    res.json({ message: "Welcome to your profile!", user: req.user });
});


app.get('/admin', auth("admin"), (req, res) => {
    res.json({ message: "Admin Dashboard Access Granted" });
});


app.post('/logout', (req, res) => {
    res.clearCookie("token");
    res.json({ message: "Logged out successfully" });
});

app.listen(port, () => {
    console.log(`Auth server running at http://localhost:${port}`);
});
