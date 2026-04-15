# 🔐 SecureChat

A real-time, end-to-end encrypted messenger. Messages are encrypted client-side using the Web Crypto API (ECDH + AES-GCM) — **the server never sees plaintext messages**.

---

## 🚀 Deploy to Render (step by step)

### 1. Set up the project in VS Code

Open a terminal in VS Code and run:

```bash
npm install
```

### 2. Push to GitHub

1. Go to [github.com](https://github.com) and create a **New Repository** (e.g. `securechat`)
2. In your VS Code terminal:

```bash
git init
git add .
git commit -m "first commit"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/securechat.git
git push -u origin main
```

### 3. Deploy on Render

1. Go to [render.com](https://render.com) and sign in (free account works)
2. Click **New → Web Service**
3. Connect your GitHub repo (`securechat`)
4. Fill in:
   - **Name**: securechat (or anything)
   - **Build Command**: `npm install`
   - **Start Command**: `node server.js`
   - **Instance Type**: Free
5. Click **Create Web Service**
6. Wait ~2 minutes — Render will give you a URL like `https://securechat-xxxx.onrender.com`
7. Share that URL with your friends!

---

## ⚠️ Data persistence note

Render's free tier uses **ephemeral storage** — `data.json` resets when the service restarts or redeploys. To keep data permanently, connect a **free Render PostgreSQL database** and swap the JSON file storage in `server.js` for database queries.

---

## 🔒 How encryption works

1. **Registration**: The browser generates an ECDH P-256 key pair. The private key is wrapped (encrypted) with a key derived from the user's password via PBKDF2 (150,000 iterations). Only the encrypted private key and public key are sent to the server.

2. **Login**: The server returns the encrypted private key. The browser re-derives the wrapping key from the password and decrypts the private key locally. The private key **never leaves the browser in plaintext**.

3. **Messaging**: When Alice messages Bob, the browser computes a shared ECDH secret from Alice's private key + Bob's public key. This derives an AES-256-GCM key unique to this conversation. The message is encrypted before sending.

4. **Decryption**: Bob computes the identical shared secret using his private key + Alice's public key. The derived AES key is the same, so Bob can decrypt.

The server stores only encrypted ciphertext. Even if the server is compromised, messages cannot be read.

---

## 🖥️ Run locally

```bash
npm install
node server.js
# Open http://localhost:3000
```

For hot-reload during development:
```bash
npm run dev
```
