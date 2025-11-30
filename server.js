const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const app = express();
const db = new sqlite3.Database("./budget.db");

// --- DB SETUP ---
db.serialize(() => {
  // Users table
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      first_name TEXT NOT NULL,
      last_name TEXT NOT NULL,
      email TEXT NOT NULL,
      sec_city TEXT NOT NULL,
      sec_color TEXT NOT NULL
    )
  `);

  // User data: income + calendar
  db.run(`
    CREATE TABLE IF NOT EXISTS user_data (
      user_id INTEGER PRIMARY KEY,
      income_amount REAL DEFAULT 0,
      income_freq TEXT DEFAULT 'weekly',
      cal_month INTEGER DEFAULT 0,
      cal_year INTEGER DEFAULT 2025,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  // Bills
  db.run(`
    CREATE TABLE IF NOT EXISTS bills (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      category TEXT NOT NULL,
      amount REAL NOT NULL DEFAULT 0,
      due_day INTEGER,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);
});

// --- MIDDLEWARE ---
app.use(express.static(path.join(__dirname, "public")));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(
  session({
    secret: "super_secret_budget_session_key",
    resave: false,
    saveUninitialized: false,
  })
);

// --- HELPERS ---
const DEFAULT_BILLS = [
  { cat: "Rent", amount: 0, due: 1 },
  { cat: "Internet", amount: 0, due: 7 },
  { cat: "Electric/Heat", amount: 0, due: 10 },
  { cat: "Car Payment", amount: 0, due: 15 },
  { cat: "Car Insurance", amount: 0, due: 15 },
  { cat: "Subscriptions", amount: 0, due: 18 },
  { cat: "Phone Bills", amount: 0, due: 20 },
];

function requireLogin(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ loggedIn: false, message: "Not logged in" });
  }
  next();
}

// --- API ROUTES ---

// Register / Create Account
app.post("/api/register", async (req, res) => {
  try {
    const {
      firstName,
      lastName,
      email,
      username,
      password,
      secCity,
      secColor,
    } = req.body;

    if (
      !firstName ||
      !lastName ||
      !email ||
      !username ||
      !password ||
      !secCity ||
      !secColor
    ) {
      return res.json({ success: false, message: "Please fill in all fields." });
    }

    const hashed = await bcrypt.hash(password, 10);
    const lowerEmail = email.trim().toLowerCase();
    const city = secCity.trim().toLowerCase();
    const color = secColor.trim().toLowerCase();

    db.serialize(() => {
      db.run(
        `
        INSERT INTO users (username, password_hash, first_name, last_name, email, sec_city, sec_color)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `,
        [username.trim(), hashed, firstName.trim(), lastName.trim(), lowerEmail, city, color],
        function (err) {
          if (err) {
            console.error(err);
            return res.json({
              success: false,
              message: "Username already exists or error saving user.",
            });
          }

          const userId = this.lastID;
          const now = new Date();

          db.run(
            `
            INSERT INTO user_data (user_id, income_amount, income_freq, cal_month, cal_year)
            VALUES (?, 0, 'weekly', ?, ?)
          `,
            [userId, now.getMonth(), now.getFullYear()],
            (err2) => {
              if (err2) console.error(err2);
            }
          );

          const stmt = db.prepare(
            `INSERT INTO bills (user_id, category, amount, due_day) VALUES (?, ?, ?, ?)`
          );
          DEFAULT_BILLS.forEach((b) => {
            stmt.run(userId, b.cat, b.amount, b.due);
          });
          stmt.finalize();

          return res.json({
            success: true,
            message: "Account created. Please log in.",
          });
        }
      );
    });
  } catch (e) {
    console.error(e);
    res.json({ success: false, message: "Server error during registration." });
  }
});

// Login
app.post("/api/login", (req, res) => {
  const { username, password } = req.body;

  db.get(
    `SELECT * FROM users WHERE username = ?`,
    [username.trim()],
    async (err, user) => {
      if (err) {
        console.error(err);
        return res.json({ success: false, message: "Server error." });
      }
      if (!user) {
        return res.json({
          success: false,
          message: "Incorrect username or password.",
        });
      }

      const match = await bcrypt.compare(password, user.password_hash);
      if (!match) {
        return res.json({
          success: false,
          message: "Incorrect username or password.",
        });
      }

      req.session.userId = user.id;
      req.session.username = user.username;

      res.json({
        success: true,
        message: "Logged in successfully.",
        username: user.username,
      });
    }
  );
});

// Logout
app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.json({ success: true });
  });
});

// Get current user + budget data
app.get("/api/me", (req, res) => {
  if (!req.session.userId) {
    return res.json({ loggedIn: false });
  }

  const userId = req.session.userId;

  db.get(
    `SELECT id, username, first_name, last_name, email FROM users WHERE id = ?`,
    [userId],
    (err, user) => {
      if (err || !user) {
        console.error(err);
        return res.json({ loggedIn: false });
      }

      db.get(
        `SELECT income_amount, income_freq, cal_month, cal_year FROM user_data WHERE user_id = ?`,
        [userId],
        (err2, dataRow) => {
          if (err2) console.error(err2);

          db.all(
            `SELECT category, amount, due_day FROM bills WHERE user_id = ? ORDER BY id`,
            [userId],
            (err3, billRows) => {
              if (err3) console.error(err3);

              const data = {
                income: {
                  amount: dataRow ? dataRow.income_amount : 0,
                  freq: dataRow ? dataRow.income_freq : "weekly",
                },
                calendar: {
                  month: dataRow ? dataRow.cal_month : 0,
                  year: dataRow ? dataRow.cal_year : 2025,
                },
                bills: (billRows || []).map((b) => ({
                  cat: b.category,
                  amount: b.amount,
                  due: b.due_day,
                })),
              };

              res.json({
                loggedIn: true,
                user,
                data,
              });
            }
          );
        }
      );
    }
  );
});

// Save budget data (bills, income, calendar)
app.post("/api/save-data", requireLogin, (req, res) => {
  const userId = req.session.userId;
  const { income, calendar, bills } = req.body;

  db.serialize(() => {
    db.run(
      `
      INSERT INTO user_data (user_id, income_amount, income_freq, cal_month, cal_year)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET
        income_amount = excluded.income_amount,
        income_freq   = excluded.income_freq,
        cal_month     = excluded.cal_month,
        cal_year      = excluded.cal_year
    `,
      [
        userId,
        income?.amount || 0,
        income?.freq || "weekly",
        calendar?.month || 0,
        calendar?.year || 2025,
      ],
      (err) => {
        if (err) console.error(err);
      }
    );

    db.run(`DELETE FROM bills WHERE user_id = ?`, [userId], (err2) => {
      if (err2) console.error(err2);

      const stmt = db.prepare(
        `INSERT INTO bills (user_id, category, amount, due_day) VALUES (?, ?, ?, ?)`
      );
      (bills || []).forEach((b) => {
        stmt.run(userId, b.cat || "", b.amount || 0, b.due || null);
      });
      stmt.finalize(() => {
        res.json({ success: true });
      });
    });
  });
});

// Reset password: verify security answers
app.post("/api/reset-verify", (req, res) => {
  const { username, city, color } = req.body;
  const ct = (city || "").trim().toLowerCase();
  const cl = (color || "").trim().toLowerCase();

  db.get(
    `SELECT id, sec_city, sec_color FROM users WHERE username = ?`,
    [username.trim()],
    (err, user) => {
      if (err || !user) {
        return res.json({
          success: false,
          message: "No account found with that username.",
        });
      }

      if (user.sec_city === ct && user.sec_color === cl) {
        req.session.resetUserId = user.id;
        return res.json({ success: true });
      } else {
        return res.json({
          success: false,
          message: "Security answers do not match our records.",
        });
      }
    }
  );
});

// Reset password: set new one
app.post("/api/reset-password", async (req, res) => {
  const resetUserId = req.session.resetUserId;
  const { newPassword } = req.body;

  if (!resetUserId) {
    return res.json({
      success: false,
      message: "Reset session not found. Please verify again.",
    });
  }

  if (!newPassword || newPassword.trim().length < 3) {
    return res.json({
      success: false,
      message: "Password must be at least 3 characters.",
    });
  }

  const hashed = await bcrypt.hash(newPassword.trim(), 10);

  db.run(
    `UPDATE users SET password_hash = ? WHERE id = ?`,
    [hashed, resetUserId],
    (err) => {
      if (err) {
        console.error(err);
        return res.json({
          success: false,
          message: "Error updating password.",
        });
      }

      req.session.resetUserId = null;
      res.json({ success: true, message: "Password updated. Please log in." });
    }
  );
});

// Forgot username
app.post("/api/forgot-username", (req, res) => {
  const { firstName, lastName, email } = req.body;

  const fn = (firstName || "").trim().toLowerCase();
  const ln = (lastName || "").trim().toLowerCase();
  const em = (email || "").trim().toLowerCase();

  db.get(
    `
    SELECT username FROM users
    WHERE LOWER(first_name) = ? AND LOWER(last_name) = ? AND LOWER(email) = ?
  `,
    [fn, ln, em],
    (err, row) => {
      if (err) {
        console.error(err);
        return res.json({
          success: false,
          message: "Server error while looking up username.",
        });
      }
      if (!row) {
        return res.json({
          success: false,
          message: "No account found with that information.",
        });
      }
      res.json({ success: true, username: row.username });
    }
  );
});

// --- START SERVER ---
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
