require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "cafe_of_koushik_secret_key_2026";
const COOKIE_NAME = "cafe_gemini_token";
const LEGACY_COOKIE_NAME = "cafe_koushik_token";
const COOKIE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

app.set("trust proxy", 1);
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

mongoose
  .connect(process.env.MONGODB_URI)
  .then(() => console.log("Connected to MongoDB successfully!"))
  .catch((err) => console.error("MongoDB connection error:", err));

function parseCookies(cookieHeader = "") {
  const cookies = {};
  if (!cookieHeader) return cookies;
  cookieHeader.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      const key = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      try { cookies[key] = decodeURIComponent(val); } catch { cookies[key] = val; }
    }
  });
  return cookies;
}

function getCookieOptions(req) {
  const isHttps =
    req.secure ||
    req.headers["x-forwarded-proto"] === "https" ||
    process.env.NODE_ENV === "production";
  return {
    httpOnly: true,
    secure: isHttps,
    sameSite: isHttps ? "none" : "lax",
    maxAge: COOKIE_MAX_AGE_MS,
    path: "/",
  };
}

function extractToken(req) {
  const authHeader = req.headers.authorization || "";
  if (authHeader.startsWith("Bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[COOKIE_NAME] || cookies[LEGACY_COOKIE_NAME] || null;
}

function sanitizeCartItems(rawItems) {
  if (!Array.isArray(rawItems)) return [];
  const merged = new Map();
  for (const entry of rawItems) {
    const id = Number(entry?.id ?? entry?.itemId);
    const qty = Math.floor(Number(entry?.qty ?? entry?.quantity ?? 0));
    if (Number.isInteger(id) && id > 0 && Number.isInteger(qty) && qty > 0) {
      merged.set(id, Math.min(qty, 99));
    }
  }
  return Array.from(merged.entries()).map(([id, qty]) => ({ id, qty }));
}

function signUserToken(user) {
  return jwt.sign(
    { userId: user._id.toString(), username: user.username, email: user.email },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function authMiddleware(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({ success: false, message: "Please log in." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = {
      id: decoded.userId,
      userId: decoded.userId,
      username: decoded.username,
      email: decoded.email,
    };
    req.authToken = token;
    next();
  } catch {
    return res.status(401).json({ success: false, message: "Session expired. Please log in again." });
  }
}

const cartItemSchema = new mongoose.Schema(
  { id: { type: Number, required: true }, qty: { type: Number, required: true, min: 1 } },
  { _id: false }
);

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true },
    cart: { type: [cartItemSchema], default: [] },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);

const orderSchema = new mongoose.Schema(
  {
    orderId: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", index: true },
    items: [{ id: mongoose.Schema.Types.Mixed, name: String, price: Number, qty: Number }],
    totalPrice: { type: Number, required: true },
  },
  { timestamps: true }
);

const Order = mongoose.model("Order", orderSchema);

app.get("/", (req, res) => {
  res.json({ success: true, message: "Cafe Gemini backend is running!" });
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;
    if (!username || !email || !password) {
      return res.status(400).json({ success: false, message: "Username, email, and password are required." });
    }
    if (username.trim().length < 3) {
      return res.status(400).json({ success: false, message: "Username must be at least 3 characters." });
    }
    if (password.length < 6) {
      return res.status(400).json({ success: false, message: "Password must be at least 6 characters." });
    }

    const cleanUsername = username.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (await User.findOne({ email: cleanEmail })) {
      return res.status(409).json({ success: false, message: "An account with this email already exists." });
    }
    if (await User.findOne({ username: cleanUsername })) {
      return res.status(409).json({ success: false, message: "This username is already taken." });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = await User.create({
      username: cleanUsername,
      email: cleanEmail,
      password: hashedPassword,
      cart: [],
    });

    res.status(201).json({
      success: true,
      message: "Account created successfully! Please log in.",
      user: { id: newUser._id, username: newUser.username, email: newUser.email, cart: [] },
    });
  } catch (error) {
    console.error("Register error:", error);
    res.status(500).json({ success: false, message: "Server error during registration." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { identifier, email, password } = req.body;
    const loginId = (identifier || email || "").trim();
    if (!loginId || !password) {
      return res.status(400).json({ success: false, message: "Email/Username and password are required." });
    }

    const user = await User.findOne({
      $or: [{ email: loginId.toLowerCase() }, { username: loginId }],
    });
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ success: false, message: "Invalid email/username or password." });
    }

    const token = signUserToken(user);
    const savedCart = sanitizeCartItems(user.cart);
    res.cookie(COOKIE_NAME, token, getCookieOptions(req));

    res.status(200).json({
      success: true,
      message: "Login successful!",
      token,
      user: { id: user._id, username: user.username, email: user.email, cart: savedCart },
      cart: savedCart,
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ success: false, message: "Server error during login." });
  }
});

app.get("/api/auth/me", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("username email cart");
    if (!user) {
      res.clearCookie(COOKIE_NAME, getCookieOptions(req));
      res.clearCookie(LEGACY_COOKIE_NAME, getCookieOptions(req));
      return res.status(401).json({ success: false, message: "User account not found." });
    }
    const savedCart = sanitizeCartItems(user.cart);
    res.status(200).json({
      success: true,
      token: req.authToken,
      user: { id: user._id, username: user.username, email: user.email, cart: savedCart },
      cart: savedCart,
    });
  } catch (error) {
    console.error("Session restore error:", error);
    res.status(500).json({ success: false, message: "Could not restore session." });
  }
});

app.post("/api/auth/logout", (req, res) => {
  const opts = getCookieOptions(req);
  const clearOpts = { httpOnly: opts.httpOnly, secure: opts.secure, sameSite: opts.sameSite, path: opts.path };
  res.clearCookie(COOKIE_NAME, clearOpts);
  res.clearCookie(LEGACY_COOKIE_NAME, clearOpts);
  res.status(200).json({ success: true, message: "Logged out successfully." });
});

app.get("/api/cart", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("cart");
    if (!user) return res.status(404).json({ success: false, message: "User not found." });
    const items = sanitizeCartItems(user.cart);
    res.status(200).json({ success: true, items, cart: items });
  } catch (error) {
    console.error("Fetch cart error:", error);
    res.status(500).json({ success: false, message: "Failed to load saved cart." });
  }
});

app.put("/api/cart", authMiddleware, async (req, res) => {
  try {
    const cleanItems = sanitizeCartItems(req.body.items);
    const updatedUser = await User.findByIdAndUpdate(
      req.user.id,
      { $set: { cart: cleanItems } },
      { new: true, select: "cart" }
    );
    if (!updatedUser) return res.status(404).json({ success: false, message: "User not found." });
    res.status(200).json({ success: true, items: updatedUser.cart, cart: updatedUser.cart });
  } catch (error) {
    console.error("Save cart error:", error);
    res.status(500).json({ success: false, message: "Failed to save cart." });
  }
});

// ইউজারের অর্ডার হিস্ট্রি API (নতুন অর্ডার আগে দেখাবে)
app.get("/api/orders", authMiddleware, async (req, res) => {
  try {
    const userOrders = await Order.find({ userId: req.user.id })
      .sort({ createdAt: -1 })
      .lean();

    const orders = userOrders.map((o) => ({
      id: o._id,
      orderId: o.orderId,
      items: o.items || [],
      totalPrice: o.totalPrice,
      createdAt: o.createdAt,
    }));

    res.status(200).json({ success: true, count: orders.length, orders });
  } catch (error) {
    console.error("Fetch orders error:", error);
    res.status(500).json({ success: false, message: "Failed to load order history." });
  }
});

// নতুন অর্ডার সেভ API
app.post("/api/orders", authMiddleware, async (req, res) => {
  try {
    const { items, totalPrice } = req.body;
    if (!items || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ success: false, message: "Cart is empty!" });
    }

    const orderId = "CG-" + Math.floor(100000 + Math.random() * 900000);
    const createdOrder = await Order.create({
      orderId,
      userId: req.user.id,
      items,
      totalPrice,
    });

    await User.findByIdAndUpdate(req.user.id, { $set: { cart: [] } });

    res.status(201).json({
      success: true,
      orderId,
      order: {
        id: createdOrder._id,
        orderId: createdOrder.orderId,
        items: createdOrder.items,
        totalPrice: createdOrder.totalPrice,
        createdAt: createdOrder.createdAt,
      },
      message: "Order received successfully!",
    });
  } catch (error) {
    console.error("Order error:", error);
    res.status(500).json({ success: false, message: "Failed to save order." });
  }
});

app.listen(PORT, () => console.log(`Cafe Gemini server running on port ${PORT}`));