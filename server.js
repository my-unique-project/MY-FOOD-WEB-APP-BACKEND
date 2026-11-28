const express = require("express");
const cors = require("cors");

const app = express();
//const PORT = 3000;
const PORT = process.env.PORT || 3000; 

// Middleware
app.use(cors()); // ফ্রন্টএন্ড থেকে রিকোয়েস্ট allow করবে
app.use(express.json()); // ফ্রন্টএন্ড থেকে আসা JSON ডেটা পড়তে সাহায্য করবে

// অর্ডার রিসিভ করার POST API
app.post("/api/orders", (req, res) => {
  const { items, totalPrice } = req.body;

  // কার্ট খালি থাকলে এরর রিটার্ন করবে
  if (!items || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({
      success: false,
      message: "Cart is empty!"
    });
  }

  // নতুন Order ID তৈরি
  const orderId = "SB-" + Math.floor(100000 + Math.random() * 900000);

  // Node / Express Console-এ অর্ডার প্রিন্ট করা
  console.log("\n=========================================");
  console.log(`NEW ORDER RECEIVED: ${orderId}`);
  console.log(`Time: ${new Date().toLocaleString()}`);
  console.log("-----------------------------------------");

  items.forEach((item, index) => {
    console.log(
      `${index + 1}. Item ID: ${item.id} | Name: ${item.name} | Price: ₹${item.price} | Qty: ${item.qty}`
    );
  });

  // সুন্দর টেবিল আকারে কনসোলে দেখার জন্য
  console.table(
    items.map((item) => ({
      "Item ID": item.id,
      "Item Name": item.name,
      "Price (₹)": item.price,
      "Qty": item.qty,
      "Subtotal (₹)": item.price * item.qty
    }))
  );

  console.log(`TOTAL AMOUNT: ₹${totalPrice}`);
  console.log("=========================================\n");

  // ফ্রন্টএন্ডে সফল রেসপন্স পাঠানো
  res.status(201).json({
    success: true,
    orderId: orderId,
    message: "Order received successfully!"
  });
});

app.listen(PORT, () => {
  console.log(`Server is running at http://localhost:${PORT}`);
});
