const express = require("express");

const app = express();

app.get("/welcome", (req, res) => {
  const name = req.query.name || "visitor";
  const page = `
    <html>
      <body>
        <h1>Welcome, ${name}!</h1>
        <p>Thanks for visiting our store.</p>
      </body>
    </html>`;
  res.send(page);
});

app.listen(3000, () => {
  console.log("Listening on port 3000");
});
