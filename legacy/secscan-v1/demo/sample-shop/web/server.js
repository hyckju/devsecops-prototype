const express = require("express");
const fs = require("fs");
const child_process = require("child_process");

const app = express();

app.get("/report", (req, res) => {
  // 취약: 경로 조작 (CWE-22)
  const data = fs.readFileSync("./reports/" + req.query.name, "utf8");
  res.send(data);
});

app.get("/thumb", (req, res) => {
  // 취약: 명령어 인젝션 (CWE-78)
  child_process.exec(`convert ${req.query.src} -resize 100x100 thumb.png`);
  res.send("ok");
});

app.get("/items", async (req, res) => {
  // 취약: SQL 인젝션 (CWE-89)
  const rows = await db.query(`SELECT * FROM items WHERE category = '${req.query.cat}'`);
  res.json(rows);
});

app.listen(3000);
