const express = require("express");
const app = express();

const allowed = ["https://shop.example", "https://admin.shop.example"];

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (allowed.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  next();
});

app.get("/profile", (req, res) => res.json({ name: "demo" }));

app.listen(3000);
