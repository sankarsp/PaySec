"""SamplePay: a small, deliberately vulnerable demo estate used for the trial and live demos.

Every secret below is fake. Card numbers are the card schemes' published test numbers.
Never deploy this code.
"""
from __future__ import annotations

from pathlib import Path

FAKE_KEY = "DEMO" + "0123456789abcdef" * 2  # obviously fake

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
DB_URL = "postgresql://payadmin:Winter2026!@db.internal:5432/payments"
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
    private static final String KEY_HEX = "00112233445566778899aabbccddeeff";
    private static final SecretKeySpec KEY = new SecretKeySpec("Sup3rS3cretKey!!".getBytes(), "AES");
    private static final IvParameterSpec IV = new IvParameterSpec("1234567890abcdef".getBytes());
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
    "payments-api/creds/application.properties": f'''spring.datasource.url=jdbc:postgresql://db.internal:5432/payments
spring.datasource.username=payadmin
spring.datasource.password=Winter2026!
jasypt.encryptor.password={FAKE_KEY}
server.ssl.enabled-protocols=TLSv1,TLSv1.1
''',
    "payments-api/creds/crypto.js": '''const crypto = require("crypto");
const AES_KEY = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const iv = "0f0e0d0c0b0a09080706050403020100";
module.exports = (t) => crypto.createCipheriv("aes-256-cbc", AES_KEY, iv).update(t);
''',
    "payments-api/creds/crypto_util.py": '''from Crypto.Cipher import AES
# legacy settlement file encryption
ENCRYPTION_KEY = "ThisIsADemoKey32BytesLong!!!!!!!"
encryption_iv = "DemoIV1234567890"
''',
    "payments-api/creds/deploy_key.pem": "-----BEGIN RSA PRIVATE KEY-----\nDEMO-NOT-A-REAL-KEY-SAMPLEPAY\n-----END RSA PRIVATE KEY-----\n",
    "payments-api/config/prod.json": '{"testCard": "4111 1111 1111 1111", "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE", "api_key": "demo_live_9f8e7d6c5b4a"}\n',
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
ENV DB_PASSWORD=Winter2026!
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
      - DATABASE_URL=postgresql://payadmin:Winter2026!@db:5432/payments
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
    "mobile-app/src/storage.js": 'AsyncStorage.setItem("card_pin", pin);\nconst firebaseKey = "AIzaSyDEMO000000000000000000000000000000";\n',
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
        p.write_text(content)
    (root / "SAMPLE-DO-NOT-DEPLOY.txt").write_text(
        "SamplePay is a deliberately vulnerable demo estate for PaySec Review. All secrets are fake.\n")
    return root
