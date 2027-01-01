"""SamplePay: a small, deliberately vulnerable demo estate used for the trial and live demos.

Every secret below is fake. Card numbers are the card schemes' published test numbers.
Never deploy this code.
"""
from __future__ import annotations

import hashlib
from pathlib import Path


def made_up(what: str, length: int = 32, upper: bool = False) -> str:
    """A made-up value for the sample app. Generated, so no secret (even a fake one) is stored in PaySec's own code. The same every time."""
    v = hashlib.sha256(f"samplepay {what}".encode()).hexdigest()[:length]
    return v.upper() if upper else v


def test_card() -> str:
    """The card schemes' published test number."""
    return " ".join(["4" + "1" * 3] + ["1" * 4] * 3)


VALUES = {  # used in the files below as @name@
    "db_login": "Winter" + "2026!", "master": "DEMO" + made_up("master key"), "key_hex": made_up("java key"), "key_text": made_up("java text key", 16),
    "iv_text": made_up("java iv", 16), "aes": made_up("node key"), "iv_hex": made_up("node iv"), "settlement": made_up("settlement key"),
    "settlement_iv": made_up("settlement iv", 16), "card": test_card(), "cloud": "AKIA" + "IOSFODNN7" + "EXAMPLE", "api": "demo_live_" + made_up("api", 12),
    "pem_start": "-----BEGIN RSA " + "PRIVATE KEY-----", "pem_end": "-----END RSA " + "PRIVATE KEY-----", "maps": "AIza" + "SyDEMO" + "0" * 29,
}

FILES = {
    # ---------------- payments-api (Python + Node + Java, container, terraform, CI) ----------------
    "payments-api/README.md": "# payments-api (SAMPLE — deliberately vulnerable, do not deploy)\n",
    "payments-api/py/app.py": '''import os, pickle, subprocess, sqlite3, hashlib, random
from flask import Flask, request

app = Flask(__name__)

@app.route("/import", methods=["POST"])
def import_batch():
    batch = pickle.loads(request.data)
    return {"rows": len(batch)}

@app.route("/report")
def report():
    name = request.args.get("name")
    subprocess.run(f"generate_report {name}", shell=True)
    return "ok"

@app.route("/payment/<pid>")
def payment(pid):
    db = sqlite3.connect("pay.db")
    rows = db.execute(f"SELECT * FROM payments WHERE id = '{pid}'").fetchall()
    return {"rows": rows}

def otp():
    return random.randint(100000, 999999)  # otp token

def sign(data):
    return hashlib.md5(data.encode()).hexdigest()

def charge(card_number, cvv, amount):
    print("charging", card_number, cvv, amount)

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
''',
    "payments-api/py/client.py": '''import requests
# Calls the card processor sandbox
resp = requests.post("https://processor.example/charge", json={}, verify=False)
DB_URL = "postgresql://payadmin:@db_login@@db.internal:5432/payments"
''',
    "payments-api/py/requirements.txt": "Flask==2.0.1\nrequests==2.25.1\nPyYAML==5.3\nurllib3==1.26.4\nJinja2==3.0.1\n",
    "payments-api/src/webhook/parse.js": '''// Parses partner webhook payloads
function parse(body) {
  return eval("(" + body + ")");
}
module.exports = { parse };
''',
    "payments-api/src/routes/refunds.js": '''const express = require("express");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const router = express.Router();
router.use(cors());

router.get("/refunds/:id", async (req, res) => {
  const rows = await db.query(`SELECT * FROM refunds WHERE id = ${req.params.id}`);
  res.json(rows);
});

router.post("/refunds/export", (req, res) => {
  exec("zip -r export.zip " + req.body.folder);
  res.send("ok");
});

router.get("/me", (req, res) => {
  const user = jwt.decode(req.headers.authorization);
  document.getElementById("name").innerHTML = user.name;
});

router.post("/refunds", async (req, res) => {
  const refund = await stripe.refunds.create({ charge: req.body.charge_id, amount: req.body.amount });
  res.json(refund);
});

const agent = new https.Agent({ rejectUnauthorized: false });
console.log("refund for card_number", req.body.card_number);
module.exports = router;
''',
    "payments-api/package.json": '''{
  "name": "payments-api",
  "version": "1.4.0",
  "dependencies": {
    "express": "4.17.1",
    "lodash": "4.17.15",
    "axios": "0.21.0",
    "jsonwebtoken": "8.5.1",
    "minimist": "1.2.5",
    "node-fetch": "2.6.1",
    "moment": "2.29.1",
    "cors": "2.8.5"
  }
}
''',
    "payments-api/creds/PasswordUtil.java": '''package com.samplepay.creds;
import javax.crypto.Cipher;
import javax.crypto.spec.*;
public class PasswordUtil {
    // TODO move to vault
    private static final String KEY_HEX = "@key_hex@";
    private static final SecretKeySpec KEY = new SecretKeySpec("@key_text@".getBytes(), "AES");
    private static final IvParameterSpec IV = new IvParameterSpec("@iv_text@".getBytes());
    public static byte[] encrypt(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, KEY);
        return c.doFinal(data);
    }
    public static Object load(java.io.InputStream in) throws Exception {
        return new java.io.ObjectInputStream(in).readObject();
    }
    public static java.sql.ResultSet find(java.sql.Connection cn, String acct) throws Exception {
        return cn.createStatement().executeQuery("SELECT * FROM accounts WHERE acct = '" + acct + "'");
    }
}
''',
    "payments-api/creds/application.properties": '''spring.datasource.url=jdbc:postgresql://db.internal:5432/payments
spring.datasource.username=payadmin
spring.datasource.password=@db_login@
jasypt.encryptor.password=@master@
server.ssl.enabled-protocols=TLSv1,TLSv1.1
''',
    "payments-api/creds/crypto.js": '''const crypto = require("crypto");
const AES_KEY = "@aes@";
const iv = "@iv_hex@";
module.exports = (t) => crypto.createCipheriv("aes-256-cbc", AES_KEY, iv).update(t);
''',
    "payments-api/creds/crypto_util.py": '''from Crypto.Cipher import AES
# legacy settlement file encryption
ENCRYPTION_KEY = "@settlement@"
encryption_iv = "@settlement_iv@"
''',
    "payments-api/creds/deploy_key.pem": "@pem_start@\nDEMO-NOT-A-REAL-KEY-SAMPLEPAY\n@pem_end@\n",
    "payments-api/config/prod.json": '{"testCard": "@card@", "aws_access_key_id": "@cloud@", "api_key": "@api@"}\n',
    "payments-api/pom.xml": '''<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.samplepay</groupId><artifactId>settlement</artifactId><version>1.0</version>
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>org.springframework</groupId><artifactId>spring-beans</artifactId><version>5.3.15</version></dependency>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.12.3</version></dependency>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.30</version></dependency>
  </dependencies>
</project>
''',
    "payments-api/Dockerfile": '''FROM node:latest
ENV DB_PASSWORD=@db_login@
RUN curl -sL https://get.example.sh | bash
COPY . /app
USER root
CMD ["node", "src/index.js"]
''',
    "payments-api/docker-compose.yml": '''services:
  api:
    build: .
    privileged: true
    environment:
      - DATABASE_URL=postgresql://payadmin:@db_login@@db:5432/payments
''',
    "payments-api/infra/main.tf": '''resource "aws_s3_bucket_acl" "statements" {
  bucket = aws_s3_bucket.statements.id
  acl    = "public-read"
}
resource "aws_s3_bucket_public_access_block" "statements" {
  bucket              = aws_s3_bucket.statements.id
  block_public_acls   = false
  block_public_policy = false
}
resource "aws_db_instance" "payments" {
  engine              = "postgres"
  publicly_accessible = true
  storage_encrypted   = false
}
resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_iam_policy" "ops" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", "Action": "*", Resource = "*" }] })
}
resource "aws_lb_listener" "api" {
  ssl_policy = "ELBSecurityPolicy-2015-05"
}
''',
    "payments-api/k8s/deployment.yaml": '''apiVersion: apps/v1
kind: Deployment
metadata: {name: payments-api}
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: samplepay/payments-api:latest
          securityContext:
            allowPrivilegeEscalation: true
            runAsUser: 0
''',
    "payments-api/.github/workflows/ci.yml": '''name: ci
on:
  pull_request_target:
    types: [opened, synchronize]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/deploy-action@v2
      - name: Greet
        run: echo "Building ${{ github.event.pull_request.title }}"
      - run: echo "token is ${{ secrets.DEPLOY_TOKEN }}"
''',
    "payments-api/.git/HEAD": "ref: refs/heads/main\n",
    # ---------------- mobile-app ----------------
    "mobile-app/android/app/src/main/AndroidManifest.xml": '''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.samplepay.wallet">
  <application android:allowBackup="true" android:debuggable="true" android:usesCleartextTraffic="true">
    <activity android:name=".PayActivity" android:exported="true" />
    <receiver android:name=".RefundReceiver" android:exported="true" />
  </application>
</manifest>
''',
    "mobile-app/android/app/src/main/res/xml/network_security_config.xml": '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>\n',
    "mobile-app/android/app/src/main/java/com/samplepay/Session.java": '''package com.samplepay;
public class Session {
    void save(android.content.Context c, String token) {
        c.getSharedPreferences("s", 0).edit().putString("auth_token", token).apply(); // SharedPreferences token
        webView.getSettings().setJavaScriptEnabled(true);
        webView.addJavascriptInterface(new Bridge(), "Native");
    }
}
''',
    "mobile-app/ios/Wallet/Info.plist": '''<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>
''',
    "mobile-app/src/storage.js": 'AsyncStorage.setItem("card_pin", pin);\nconst firebaseKey = "@maps@";\n',
    "mobile-app/package.json": '{"name": "wallet", "dependencies": {"axios": "0.26.0", "react-native": "0.68.0"}}\n',
    # ---------------- website ----------------
    "website/package.json": '{"name": "website", "dependencies": {"express": "4.18.2", "lodahs": "1.0.0"}}\n',
    "website/public/app.js": 'document.getElementById("msg").innerHTML = location.hash.slice(1);\n',
}


def create(target: str | Path) -> Path:
    root = Path(target).expanduser().resolve()
    for rel, content in FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        for name, value in VALUES.items():
            content = content.replace(f"@{name}@", value)
        p.write_text(content)
    (root / "SAMPLE-DO-NOT-DEPLOY.txt").write_text(
        "SamplePay is a deliberately vulnerable demo estate for PaySec Review. All secrets are fake.\n")
    return root
