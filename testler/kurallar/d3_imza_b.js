const crypto = require("crypto");
const express = require("express");

const app = express();
app.use(express.text({ type: "*/*" }));

app.post("/hooks/payment", (req, res) => {
  const payload = req.body;
  const expected = crypto.createHmac("sha256", process.env.WEBHOOK_KEY).update(payload).digest("hex");
  const received = String(req.get("X-Signature"));
  const a = Buffer.from(received);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.sendStatus(403);
  }
  res.sendStatus(204);
});

app.listen(3000);
