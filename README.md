# sec-log — Secure Login System

A simple, beginner-friendly secure login web application for **Task 4**, inspired by CodeLucky's *Node.js Security Best Practices for Beginners (2025)*.

## Security Features Included

- **Password Hashing (`bcrypt`)**: Hashes passwords with salt rounds (`10`) on registration and verifies them with `bcrypt.compare` on login.
- **Input Validation (`Joi`)**: Validates name, email format, and minimum password length (8+ characters).
- **SQL Injection Prevention**: Uses parameterized SQLite queries (`?` placeholders) everywhere.
- **Session Management (`express-session`)**: Uses `httpOnly` and `sameSite: "lax"` cookies, regenerates the session ID on login, and destroys the session on logout.
- **Security Headers (`helmet`)**: Sets standard HTTP protection headers automatically.
- **Rate Limiting (`express-rate-limit`)**: Limits repeated `/api/register` and `/api/login` attempts to deter brute-force attacks.
- **Secrets & Error Hygiene (`dotenv`)**: Keeps secrets in `.env` (gitignored) and hides stack traces when `NODE_ENV=production`.

## Setup & Run

```bash
npm install
cp .env.example .env
# Edit .env and set a strong SESSION_SECRET
npm start
```

Open **http://localhost:3000** in your browser.

## API Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/api/register` | Register a new account (validated + bcrypt hashed) |
| `POST` | `/api/login` | Log in and start a secure session |
| `GET` | `/api/me` | Return the currently authenticated user (protected) |
| `POST` | `/api/logout` | Destroy the session and clear cookie |
