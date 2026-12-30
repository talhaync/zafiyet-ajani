const express = require("express");
const requireAuth = require("./middleware/requireAuth");
const Coupon = require("./models/coupon");

const router = express.Router();

router.get("/coupons", async (req, res) => {
  res.json(await Coupon.find({ active: true }));
});

router.post("/coupons", requireAuth, async (req, res) => {
  const coupon = new Coupon({ code: String(req.body.code) });
  await coupon.save();
  res.sendStatus(201);
});

router.delete("/coupons", requireAuth, async (req, res) => {
  await Coupon.deleteMany({ active: false });
  res.sendStatus(204);
});

module.exports = router;
