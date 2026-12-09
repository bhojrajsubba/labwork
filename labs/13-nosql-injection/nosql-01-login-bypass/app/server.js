const path = require("path");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const { MongoClient } = require("mongodb");

const APP_PORT = Number.parseInt(process.env.APP_PORT || "3000", 10);
const MODE = (process.env.MODE || "vulnerable").toLowerCase();
const MONGO_URI = process.env.MONGODB_URI || "mongodb://nosql01-db:27017/meridian";
const SESSION_SECRET = process.env.SECRET_KEY || "meridian_lab_secret_change_me";

const VICTIM_EMAIL = "alex.mercer@meridian.io";
const VICTIM_PASSWORD = "P@sswordVictim2026!";
const VICTIM_API_KEY = "sk_live_meridian_7c1f9a2e4b6d8f0a";
const VICTIM_FLAG = "FLAG{nosql_0p3r4t0r_1nj3ct10n_l0g1n_byp4ss}";
const ATTACKER_EMAIL = "robin.vance@meridian.io";
const ATTACKER_PASSWORD = "attacker123";

const DUMMY_HASH = bcrypt.hashSync("meridian-dummy-password", 10);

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
  if (req.path === "/login" || req.path === "/dashboard") {
    res.set("Cache-Control", "no-store, no-cache, private, must-revalidate");
    res.set("Pragma", "no-cache");
  }
  next();
});

app.use("/static", express.static(path.join(__dirname, "public"), { maxAge: "1d" }));

// extended: true lets Express parse bracket notation such as password[$ne]=x
// into a JavaScript object. This is standard form parsing, not a bug by itself.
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
      password: ATTACKER_PASSWORD,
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
      password: VICTIM_PASSWORD,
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

  for (const { password, ...record } of seededUsers) {
    const update = { $set: record };

    // The vulnerable build follows the legacy design and keeps a plaintext
    // comparison value. The secure build only keeps the bcrypt hash.
    if (MODE !== "secure") {
      update.$set.password = password;
    }

    await users.updateOne({ email: record.email }, update, { upsert: true });
  }

  if (MODE === "secure") {
    await users.updateMany({}, { $unset: { password: "" } });
  }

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

function renderLogin(res, { error = null, status = 200 } = {}) {
  return res.status(status).render("login", { error });
}

app.get("/", (req, res) => {
  res.render("landing", { loggedIn: Boolean(req.session.userEmail) });
});

app.get("/login", (req, res) => {
  if (req.session.userEmail) {
    res.redirect("/dashboard");
    return;
  }
  renderLogin(res);
});

app.post("/login", async (req, res, next) => {
  try {
    const email = req.body.email;
    const password = req.body.password;
    let user;

    if (MODE === "secure") {
      // SECURE: only scalar strings are accepted. Objects, arrays and
      // operators such as $ne / $gt / $regex are rejected before MongoDB.
      if (typeof email !== "string" || typeof password !== "string") {
        renderLogin(res, { error: "Invalid email or password.", status: 401 });
        return;
      }

      const normalizedEmail = email.trim().toLowerCase();
      user = await users.findOne({ email: normalizedEmail });

      const hash = user && user.password_hash ? user.password_hash : DUMMY_HASH;
      const passwordMatches = bcrypt.compareSync(password, hash);

      if (!user || !passwordMatches) {
        renderLogin(res, { error: "Invalid email or password.", status: 401 });
        return;
      }
    } else {
      // VULNERABLE: the raw request body is passed straight into MongoDB.
      // Sending password[$ne]=x turns the predicate into
      // { password: { $ne: "x" } }, which matches the victim's account.
      user = await users.findOne({ email, password });

      if (!user) {
        renderLogin(res, { error: "Invalid email or password.", status: 401 });
        return;
      }
    }

    await establishSession(req, user);
    res.redirect("/dashboard");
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
      { projection: { password: 0, password_hash: 0 } }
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
