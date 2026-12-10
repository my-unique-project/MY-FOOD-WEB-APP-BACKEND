require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === "production";

// ১. গোপন ভেরিয়েবল না থাকলে সার্ভার চালু হবে না (Hardcoded secret সম্পূর্ণ বাদ)
const MONGODB_URI = process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET;

if (!MONGODB_URI) {
  console.error("FATAL: MONGODB_URI environment variable is missing.");
  process.exit(1);
}
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("FATAL: JWT_SECRET must be set and at least 32 characters long.");
  process.exit(1);
}

const COOKIE_NAME = "cafe_gemini_token";
const LEGACY_COOKIE_NAME = "cafe_koushik_token";
const COOKIE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

// ২. সার্ভার-সাইড আসল মেনু ও দাম (ক্লায়েন্টের পাঠানো দাম কখনোই বিশ্বাস করা হবে না)
const MENU_CATALOG = new Map([
  [1, { id: 1, name: "Burger", price: 150 }],
  [2, { id: 2, name: "Pizza", price: 220 }],
  [3, { id: 3, name: "Chicken Grill", price: 330 }],
  [4, { id: 4, name: "Paneer Tikka", price: 250 }],
]);

// ৩. অনুমোদিত ওয়েবসাইটের তালিকা (Strict CORS)
const ALLOWED_ORIGINS = [
  ...(!IS_PROD ? ["http://localhost:5173", "http://127.0.0.1:5173"] : []),
  ...(process.env.CLIENT_URL || "")
    .split(",")
    .map((url) => url.trim().replace(/\/+$/, ""))
    .filter(Boolean),
];

app.set("trust proxy", 1);
app.disable("x-powered-by");

// ৪. HTTP সিকিউরিটি হেডার
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
  })
);

// ৫. Strict CORS পলিসি
app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin) return callback(null, true);
      const cleanOrigin = origin.replace(/\/+$/, "");
      if (ALLOWED_ORIGINS.includes(cleanOrigin)) {
        return callback(null, true);
      }
      return callback(new Error("Not allowed by CORS"));
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

// ৬. CSRF সুরক্ষা: POST/PUT/DELETE রিকোয়েস্ট অবশ্যই অনুমোদিত Origin থেকেই আসতে হবে
app.use((req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const origin = req.headers.origin;
  if (origin) {
    const cleanOrigin = origin.replace(/\/+$/, "");
    if (!ALLOWED_ORIGINS.includes(cleanOrigin)) {
      return res.status(403).json({ success: false, message: "Forbidden origin." });
    }
  }
  next();
});

// ৭. বড় পেলোড (DoS) ঠেকাতে JSON সাইজ লিমিট
app.use(express.json({ limit: "16kb" }));

// ৮. Rate Limiting (সাধারণ API ও Auth-এর জন্য আলাদা লিমিট)
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // ১৫ মিনিট
  max: 150,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: "Too many requests. Please try again later." },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // ১৫ মিনিটে সর্বোচ্চ ১০ বার লগইন/রেজিস্টার চেষ্টা
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many login attempts. Please wait 15 minutes and try again.",
  },
});

const orderLimiter = rateLimit({
  windowMs: 10 * 60 * 1000, // ১০ মিনিটে সর্বোচ্চ ১৫টি অর্ডার
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, message: "Too many orders placed. Please try again shortly." },
});

app.use("/api", generalLimiter);

// MongoDB সংযোগ
mongoose.set("sanitizeFilter", true);
mongoose
  .connect(MONGODB_URI)
  .then(() => console.log("Connected to MongoDB successfully!"))
  .catch((err) => {
    console.error("MongoDB connection error:", err.message);
    process.exit(1);
  });

function parseCookies(cookieHeader = "") {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== "string") return cookies;
  cookieHeader.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      const key = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  });
  return cookies;
}

function getCookieOptions(req) {
  const isHttps =
    req.secure || req.headers["x-forwarded-proto"] === "https" || IS_PROD;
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
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    const bearer = authHeader.slice(7).trim();
    if (bearer && bearer.length < 2048) return bearer;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[COOKIE_NAME] || cookies[LEGACY_COOKIE_NAME] || null;
}

// শুধু মেনুতে থাকা বৈধ আইটেম ও ১–২০ কোয়ান্টিটি গ্রহণ করবে
function sanitizeCartItems(rawItems) {
  if (!Array.isArray(rawItems)) return [];
  const merged = new Map();
  for (const entry of rawItems.slice(0, 50)) {
    const id = Number(entry?.id ?? entry?.itemId);
    const qty = Math.floor(Number(entry?.qty ?? entry?.quantity ?? 0));
    if (MENU_CATALOG.has(id) && Number.isInteger(qty) && qty > 0) {
      merged.set(id, Math.min(qty, 20));
    }
  }
  return Array.from(merged.entries()).map(([id, qty]) => ({ id, qty }));
}

function signUserToken(user) {
  return jwt.sign(
    { userId: user._id.toString(), username: user.username, email: user.email },
    JWT_SECRET,
    { expiresIn: "7d", algorithm: "HS256" }
  );
}

function authMiddleware(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({ success: false, message: "Please log in." });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] });
    if (!decoded?.userId || !mongoose.Types.ObjectId.isValid(decoded.userId)) {
      return res.status(401).json({ success: false, message: "Invalid session." });
    }
    req.user = {
      id: decoded.userId,
      userId: decoded.userId,
      username: decoded.username,
      email: decoded.email,
    };
    req.authToken = token;
    next();
  } catch {
    return res
      .status(401)
      .json({ success: false, message: "Session expired. Please log in again." });
  }
}

const cartItemSchema = new mongoose.Schema(
  { id: { type: Number, required: true }, qty: { type: Number, required: true, min: 1, max: 20 } },
  { _id: false }
);

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, trim: true, minlength: 3, maxlength: 30 },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true, maxlength: 120 },
    password: { type: String, required: true },
    cart: { type: [cartItemSchema], default: [] },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);

const orderSchema = new mongoose.Schema(
  {
    orderId: { type: String, required: true, unique: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    items: [{ id: Number, name: String, price: Number, qty: Number }],
    totalPrice: { type: Number, required: true, min: 1 },
  },
  { timestamps: true }
);

const Order = mongoose.model("Order", orderSchema);

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const USERNAME_REGEX = /^[a-zA-Z0-9 _.-]{3,30}$/;

app.get("/", (req, res) => {
  res.json({ success: true, message: "Cafe Gemini backend is running!" });
});

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const { username, email, password } = req.body || {};

    // NoSQL Injection ঠেকাতে কড়া টাইপ চেক
    if (
      typeof username !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string"
    ) {
      return res
        .status(400)
        .json({ success: false, message: "Username, email, and password are required." });
    }

    const cleanUsername = username.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (!USERNAME_REGEX.test(cleanUsername)) {
      return res.status(400).json({
        success: false,
        message: "Username must be 3–30 characters (letters, numbers, spaces, _, -, .).",
      });
    }
    if (!EMAIL_REGEX.test(cleanEmail) || cleanEmail.length > 120) {
      return res
        .status(400)
        .json({ success: false, message: "Please enter a valid email address." });
    }
    if (password.length < 6 || password.length > 72) {
      return res
        .status(400)
        .json({ success: false, message: "Password must be between 6 and 72 characters." });
    }

    if (await User.findOne({ email: cleanEmail }).select("_id").lean()) {
      return res
        .status(409)
        .json({ success: false, message: "An account with this email already exists." });
    }
    if (await User.findOne({ username: cleanUsername }).select("_id").lean()) {
      return res
        .status(409)
        .json({ success: false, message: "This username is already taken." });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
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
    console.error("Register error:", error.message);
    res.status(500).json({ success: false, message: "Server error during registration." });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const { identifier, email, password } = req.body || {};
    const rawId = typeof identifier === "string" ? identifier : email;

    if (typeof rawId !== "string" || typeof password !== "string") {
      return res
        .status(400)
        .json({ success: false, message: "Email/Username and password are required." });
    }

    const loginId = rawId.trim();
    if (!loginId || !password || loginId.length > 120 || password.length > 72) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid email/username or password." });
    }

    const user = await User.findOne({
      $or: [{ email: loginId.toLowerCase() }, { username: loginId }],
    });

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res
        .status(401)
        .json({ success: false, message: "Invalid email/username or password." });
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
    console.error("Login error:", error.message);
    res.status(500).json({ success: false, message: "Server error during login." });
  }
});

app.get("/api/auth/me", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("username email cart").lean();
    if (!user) {
      const opts = getCookieOptions(req);
      const clearOpts = { httpOnly: opts.httpOnly, secure: opts.secure, sameSite: opts.sameSite, path: opts.path };
      res.clearCookie(COOKIE_NAME, clearOpts);
      res.clearCookie(LEGACY_COOKIE_NAME, clearOpts);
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
    console.error("Session restore error:", error.message);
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
    const user = await User.findById(req.user.id).select("cart").lean();
    if (!user) return res.status(404).json({ success: false, message: "User not found." });
    const items = sanitizeCartItems(user.cart);
    res.status(200).json({ success: true, items, cart: items });
  } catch (error) {
    console.error("Fetch cart error:", error.message);
    res.status(500).json({ success: false, message: "Failed to load saved cart." });
  }
});

app.put("/api/cart", authMiddleware, async (req, res) => {
  try {
    const cleanItems = sanitizeCartItems(req.body?.items);
    const updatedUser = await User.findByIdAndUpdate(
      req.user.id,
      { $set: { cart: cleanItems } },
      { new: true, select: "cart" }
    ).lean();
    if (!updatedUser) return res.status(404).json({ success: false, message: "User not found." });
    res.status(200).json({ success: true, items: updatedUser.cart, cart: updatedUser.cart });
  } catch (error) {
    console.error("Save cart error:", error.message);
    res.status(500).json({ success: false, message: "Failed to save cart." });
  }
});

app.get("/api/orders", authMiddleware, async (req, res) => {
  try {
    const userOrders = await Order.find({ userId: req.user.id })
      .sort({ createdAt: -1 })
      .limit(100)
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
    console.error("Fetch orders error:", error.message);
    res.status(500).json({ success: false, message: "Failed to load order history." });
  }
});

// নতুন অর্ডার সেভ API (সার্ভার নিজেই প্রতিটি আইটেমের আসল দাম ও মোট টাকা হিসাব করবে)
app.post("/api/orders", authMiddleware, orderLimiter, async (req, res) => {
  try {
    const cleanItems = sanitizeCartItems(req.body?.items);
    if (cleanItems.length === 0) {
      return res.status(400).json({ success: false, message: "Cart is empty or contains invalid items!" });
    }

    const verifiedItems = cleanItems.map(({ id, qty }) => {
      const menuItem = MENU_CATALOG.get(id);
      return {
        id: menuItem.id,
        name: menuItem.name,
        price: menuItem.price,
        qty,
      };
    });

    const verifiedTotalPrice = verifiedItems.reduce(
      (sum, item) => sum + item.price * item.qty,
      0
    );

    const orderId = "CG-" + crypto.randomBytes(4).toString("hex").toUpperCase();
    const createdOrder = await Order.create({
      orderId,
      userId: req.user.id,
      items: verifiedItems,
      totalPrice: verifiedTotalPrice,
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
    console.error("Order error:", error.message);
    res.status(500).json({ success: false, message: "Failed to save order." });
  }
});

// CORS বা অপ্রত্যাশিত এরর হ্যান্ডলার (সার্ভারের ভেতরের তথ্য লুকিয়ে রাখবে)
app.use((err, req, res, next) => {
  if (err?.message === "Not allowed by CORS") {
    return res.status(403).json({ success: false, message: "Origin not allowed." });
  }
  console.error("Unhandled error:", err?.message);
  res.status(500).json({ success: false, message: "Internal server error." });
});

app.listen(PORT, () => console.log(`Cafe Gemini server running on port ${PORT}`));