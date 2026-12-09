const path = require("path");
const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const { MongoClient } = require("mongodb");

const APP_PORT = Number.parseInt(process.env.APP_PORT || "3000", 10);
const MODE = (process.env.MODE || "vulnerable").toLowerCase();
const MONGO_URI = process.env.MONGODB_URI || "mongodb://nosql02-db:27017/meridian";
const SESSION_SECRET = process.env.SECRET_KEY || "meridian_lab_secret_change_me";

const VICTIM_EMAIL = "alex.mercer@meridian.io";
const VICTIM_PASSWORD = "P@sswordVictim2026!";
const VICTIM_API_KEY = "sk_live_meridian_5e8b1d4c7a2f9e6b";
const VICTIM_FLAG = "FLAG{nosql_r3s3t_t0k3n_0r4cl3}";
const ATTACKER_EMAIL = "robin.vance@meridian.io";
const ATTACKER_PASSWORD = "attacker123";

const RESET_TOKEN_TTL_MS = 15 * 60 * 1000;
const DUMMY_HASH = bcrypt.hashSync("meridian-dummy-password", 10);

const PASSWORD_POLICY = {
  minLength: 12,
  requireLowercase: true,
  requireUppercase: true,
  requireNumber: true,
  requireSymbol: true,
  summary:
    "At least 12 characters with upper and lowercase letters, a number, and a symbol.",
};

const app = express();

app.disable("x-powered-by");
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

app.locals.mode = MODE;
app.locals.money = (value) =>
  new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
  }).format(Math.abs(Number(value) || 0));
app.locals.initials = (name) =>
  String(name || "")
    .replace(/^(Dr\.|Mr\.|Ms\.)\s+/i, "")
    .split(/\s+/)
    .map((part) => part[0])
    .filter(Boolean)
    .slice(0, 2)
    .join("")
    .toUpperCase();
app.locals.firstName = (name) =>
  String(name || "")
    .replace(/^(Dr\.|Mr\.|Ms\.)\s+/i, "")
    .split(/\s+/)[0] || "there";

// Lab metadata is attached to every response so exploit.py can verify the mode.
app.use((req, res, next) => {
  res.set("X-Lab-Mode", MODE === "secure" ? "Secure" : "Vulnerable");
  res.set("X-Product", "Meridian");
  if (
    req.path === "/login" ||
    req.path === "/dashboard" ||
    req.path === "/forgot-password" ||
    req.path === "/reset-password" ||
    req.path === "/api/password-policy"
  ) {
    res.set("Cache-Control", "no-store, no-cache, private, must-revalidate");
    res.set("Pragma", "no-cache");
  }
  next();
});

app.use("/static", express.static(path.join(__dirname, "public"), { maxAge: "1d" }));

// extended: true lets Express parse bracket notation such as token[$ne]=x
// into a JavaScript object. That is normal form parsing; the bug is passing
// the resulting object into MongoDB as a query expression.
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(
  session({
    name: "meridian.sid",
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: false,
      maxAge: 1000 * 60 * 60 * 8,
    },
  })
);

let client;
let users;
let transactions;

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function connectToDatabase() {
  for (let attempt = 1; attempt <= 30; attempt += 1) {
    try {
      client = new MongoClient(MONGO_URI, { serverSelectionTimeoutMS: 2000 });
      await client.connect();
      const db = client.db();
      users = db.collection("users");
      transactions = db.collection("transactions");
      console.log(`[db] Connected to ${MONGO_URI}`);
      return;
    } catch (error) {
      console.log(`[db] Connection attempt ${attempt}/30 failed: ${error.message}`);
      if (client) {
        await client.close().catch(() => {});
      }
      await wait(2000);
    }
  }
  throw new Error("Could not connect to MongoDB");
}

function daysAgoDate(days) {
  return new Date(Date.now() - days * 24 * 60 * 60 * 1000);
}

function buildTransactions() {
  const rows = [
    ["alex.mercer@meridian.io", "Amazon Web Services", "Cloud infrastructure", -12480.0, "Cleared", "•••• 4021", 1],
    ["alex.mercer@meridian.io", "Stripe", "Payment processing", -3480.5, "Cleared", "•••• 8842", 2],
    ["alex.mercer@meridian.io", "Delta Air Lines", "Travel", -2145.8, "Pending", "•••• 1190", 4],
    ["alex.mercer@meridian.io", "Google Ads", "Marketing", -6200.0, "Cleared", "•••• 4021", 5],
    ["alex.mercer@meridian.io", "WeWork", "Facilities", -8900.0, "Cleared", "•••• 7734", 6],
    ["alex.mercer@meridian.io", "Notion", "Software", -960.0, "Cleared", "•••• 8842", 8],
    ["robin.vance@meridian.io", "Figma", "Software", -45.0, "Cleared", "•••• 6631", 3],
    ["robin.vance@meridian.io", "Uber", "Travel", -28.4, "Cleared", "•••• 6631", 7],
  ];

  return rows.map(([owner, vendor, category, amount, status, card, age]) => {
    const createdAt = daysAgoDate(age);
    return {
      owner,
      vendor,
      category,
      amount,
      status,
      card,
      createdAt,
      date: createdAt.toLocaleDateString("en-US", { month: "short", day: "2-digit" }),
    };
  });
}

async function seedDatabase() {
  const seededUsers = [
    {
      email: ATTACKER_EMAIL,
      name: "Robin Vance",
      role: "Security Analyst",
      plan: "Starter",
      company: "Meridian Labs",
      password_hash: bcrypt.hashSync(ATTACKER_PASSWORD, 10),
      apiKey: "sk_test_meridian_robin_3b7d1c9a",
      stats: {
        monthlySpend: 73.4,
        activeCards: 1,
        pendingApprovals: 0,
        budgetUtilization: 4,
        teamMembers: 1,
      },
    },
    {
      email: VICTIM_EMAIL,
      name: "Dr. Alex Mercer",
      role: "Chief Financial Officer",
      plan: "Enterprise",
      company: "Meridian Labs",
      password_hash: bcrypt.hashSync(VICTIM_PASSWORD, 10),
      apiKey: VICTIM_API_KEY,
      flag: VICTIM_FLAG,
      stats: {
        monthlySpend: 184320.55,
        activeCards: 42,
        pendingApprovals: 7,
        budgetUtilization: 68,
        teamMembers: 128,
      },
    },
  ];

  for (const record of seededUsers) {
    await users.updateOne({ email: record.email }, { $set: record }, { upsert: true });
  }

  // This build models the post-audit login: there is no legacy plaintext
  // password field. Reset tokens are cleared on startup so lab runs are
  // deterministic; a participant must request a fresh reset link.
  await users.updateMany(
    {},
    {
      $unset: {
        password: "",
        resetToken: "",
        resetTokenHash: "",
        resetTokenExpiresAt: "",
      },
    }
  );

  if ((await transactions.countDocuments()) === 0) {
    await transactions.insertMany(buildTransactions());
  }

  console.log(`[db] Meridian workspace seeded (MODE=${MODE})`);
}

function establishSession(req, user) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => {
      if (error) {
        reject(error);
        return;
      }
      req.session.userEmail = user.email;
      req.session.save((saveError) => {
        if (saveError) {
          reject(saveError);
          return;
        }
        resolve();
      });
    });
  });
}

function sha256(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function passwordPolicyError(password) {
  if (password.length < PASSWORD_POLICY.minLength) {
    return `Use at least ${PASSWORD_POLICY.minLength} characters.`;
  }
  if (!/[a-z]/.test(password)) {
    return "Add at least one lowercase letter.";
  }
  if (!/[A-Z]/.test(password)) {
    return "Add at least one uppercase letter.";
  }
  if (!/[0-9]/.test(password)) {
    return "Add at least one number.";
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    return "Add at least one symbol.";
  }
  return null;
}

function renderLogin(res, { error = null, notice = null, status = 200 } = {}) {
  return res.status(status).render("login", { error, notice });
}

function renderForgot(res, { sent = false, status = 200 } = {}) {
  return res.status(status).render("forgot-password", { sent });
}

function renderReset(res, { token = "", error = null, status = 200 } = {}) {
  return res.status(status).render("reset-password", {
    token,
    error,
    policy: PASSWORD_POLICY,
  });
}

app.get("/", (req, res) => {
  res.render("landing", { loggedIn: Boolean(req.session.userEmail) });
});

app.get("/login", (req, res) => {
  if (req.session.userEmail) {
    res.redirect("/dashboard");
    return;
  }

  const notice =
    req.query.reset === "1"
      ? "Your password has been updated. Sign in with your new password."
      : null;

  renderLogin(res, { notice });
});

// SECURE IN BOTH MODES.
// The login endpoint was repaired after the first audit: it type-checks input,
// looks up the account by email only, and verifies the password with bcrypt.
// This lab deliberately keeps the password-reset flow as the vulnerable path.
app.post("/login", async (req, res, next) => {
  try {
    const email = req.body.email;
    const password = req.body.password;

    if (typeof email !== "string" || typeof password !== "string") {
      renderLogin(res, { error: "Invalid email or password.", status: 401 });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const user = await users.findOne({ email: normalizedEmail });

    const hash = user && user.password_hash ? user.password_hash : DUMMY_HASH;
    const passwordMatches = bcrypt.compareSync(password, hash);

    if (!user || !passwordMatches) {
      renderLogin(res, { error: "Invalid email or password.", status: 401 });
      return;
    }

    await establishSession(req, user);
    res.redirect("/dashboard");
  } catch (error) {
    next(error);
  }
});

app.get("/forgot-password", (req, res) => {
  renderForgot(res, { sent: req.query.sent === "1" });
});

app.post("/forgot-password", async (req, res, next) => {
  try {
    const email = req.body.email;

    if (typeof email === "string" && email.trim()) {
      const normalizedEmail = email.trim().toLowerCase();
      const user = await users.findOne({ email: normalizedEmail });

      if (user) {
        const token = crypto.randomBytes(16).toString("hex");
        const setFields = {
          resetTokenExpiresAt: new Date(Date.now() + RESET_TOKEN_TTL_MS),
        };

        if (MODE === "secure") {
          // SECURE: only a SHA-256 digest of the token is stored. A database
          // reader cannot turn the digest back into a usable reset link.
          setFields.resetTokenHash = sha256(token);
        } else {
          // VULNERABLE: the raw token is stored and later exposed to a
          // regex-style oracle through /api/password-policy.
          setFields.resetToken = token;
        }

        await users.updateOne(
          { _id: user._id },
          {
            $set: setFields,
            $unset: MODE === "secure" ? { resetToken: "" } : { resetTokenHash: "" },
          }
        );

        // Simulated email delivery: the token is never printed or returned.
        console.log(
          `[mail] Password reset requested for ${normalizedEmail} (token generated, not logged)`
        );
      }
    }

    // Always the same response, whether or not the account exists.
    renderForgot(res, { sent: true });
  } catch (error) {
    next(error);
  }
});

app.get("/reset-password", (req, res) => {
  const token = typeof req.query.token === "string" ? req.query.token : "";
  renderReset(res, { token });
});

app.post("/api/password-policy", async (req, res, next) => {
  try {
    const token = req.body && req.body.token;

    if (token === undefined || token === null) {
      res.status(404).json({ valid: false });
      return;
    }

    if (MODE === "secure") {
      // SECURE: reject structured input before it reaches MongoDB, then look
      // up the hashed token. A regex object can no longer act as an oracle.
      if (typeof token !== "string") {
        res.status(400).json({ valid: false, error: "Invalid request." });
        return;
      }

      const user = await users.findOne({
        resetTokenHash: sha256(token),
        resetTokenExpiresAt: { $gt: new Date() },
      });

      if (!user) {
        res.status(404).json({ valid: false });
        return;
      }

      res.json({ valid: true, policy: PASSWORD_POLICY });
      return;
    }

    // VULNERABLE: token is passed straight into the query. Sending
    // {"token": {"$regex": "^a"}} asks MongoDB whether any active reset
    // token starts with "a". The 200/404 difference is the oracle.
    const user = await users.findOne({
      resetToken: token,
      resetTokenExpiresAt: { $gt: new Date() },
    });

    if (!user) {
      res.status(404).json({ valid: false });
      return;
    }

    res.json({ valid: true, policy: PASSWORD_POLICY });
  } catch (error) {
    // Malformed operators or regexes are treated as a non-match in the
    // vulnerable build so the endpoint does not leak stack traces.
    if (MODE !== "secure") {
      res.status(404).json({ valid: false });
      return;
    }
    next(error);
  }
});

app.post("/reset-password", async (req, res, next) => {
  try {
    const token = req.body.token;
    const password = req.body.password;
    const confirmPassword = req.body.confirmPassword;

    // The reset mutation validates types even in the vulnerable build. The
    // attacker must leak the real token through the oracle; they cannot
    // bypass the reset itself with token[$ne].
    if (
      typeof token !== "string" ||
      typeof password !== "string" ||
      typeof confirmPassword !== "string"
    ) {
      renderReset(res, {
        token: typeof token === "string" ? token : "",
        error: "Invalid request.",
        status: 400,
      });
      return;
    }

    if (password !== confirmPassword) {
      renderReset(res, { token, error: "Passwords do not match.", status: 400 });
      return;
    }

    const policyError = passwordPolicyError(password);
    if (policyError) {
      renderReset(res, { token, error: policyError, status: 400 });
      return;
    }

    const lookup =
      MODE === "secure"
        ? {
            resetTokenHash: sha256(token),
            resetTokenExpiresAt: { $gt: new Date() },
          }
        : {
            resetToken: token,
            resetTokenExpiresAt: { $gt: new Date() },
          };

    const user = await users.findOne(lookup);

    if (!user) {
      renderReset(res, {
        token,
        error: "This reset link is invalid or has expired.",
        status: 400,
      });
      return;
    }

    await users.updateOne(
      { _id: user._id },
      {
        $set: { password_hash: bcrypt.hashSync(password, 10) },
        $unset: {
          resetToken: "",
          resetTokenHash: "",
          resetTokenExpiresAt: "",
        },
      }
    );

    console.log(`[auth] Password reset completed for ${user.email}`);
    res.redirect("/login?reset=1");
  } catch (error) {
    next(error);
  }
});

app.get("/dashboard", async (req, res, next) => {
  try {
    if (!req.session.userEmail) {
      res.redirect("/login");
      return;
    }

    const user = await users.findOne(
      { email: req.session.userEmail },
      {
        projection: {
          password: 0,
          password_hash: 0,
          resetToken: 0,
          resetTokenHash: 0,
          resetTokenExpiresAt: 0,
        },
      }
    );

    if (!user) {
      req.session.destroy(() => {});
      res.redirect("/login");
      return;
    }

    const recentTransactions = await transactions
      .find({ owner: user.email })
      .sort({ createdAt: -1 })
      .limit(8)
      .toArray();

    res.render("dashboard", { user, transactions: recentTransactions });
  } catch (error) {
    next(error);
  }
});

app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/");
  });
});

app.get("/healthz", (req, res) => {
  res.json({ status: "ok", product: "Meridian", mode: MODE });
});

app.use((req, res) => {
  res.status(404).send("Not found");
});

app.use((error, req, res, _next) => {
  console.error("[server] Unhandled error:", error);
  res.status(500).send("Internal server error");
});

async function start() {
  await connectToDatabase();
  await users.createIndex({ email: 1 }, { unique: true });
  await seedDatabase();

  app.listen(APP_PORT, "0.0.0.0", () => {
    console.log(`[server] Meridian listening on http://0.0.0.0:${APP_PORT} (MODE=${MODE})`);
  });
}

start().catch((error) => {
  console.error("[server] Failed to start:", error);
  process.exit(1);
});
