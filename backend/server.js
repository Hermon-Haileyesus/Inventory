const express = require("express");
const bodyParser = require("body-parser");
const { Pool } = require("pg");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();

const supabase = createClient(process.env.SUPABASE_URL);

app.use(cors());

app.use(bodyParser.json());

// PostgreSQL connection
const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl:
    process.env.NODE_ENV === "production"
      ? { rejectUnauthorized: false }
      : false,
});

// ----------------------
// AUTHENTICATION
// ----------------------
const rateLimit = require("express-rate-limit");

const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  message: { error: "Too many login attempts, try again later" },
});

app.post("/auth/login", loginLimiter, async (req, res) => {
  const { username, password } = req.body;

  try {
    // Find user
    const result = await db.query("SELECT * FROM users WHERE username = $1", [
      username,
    ]);

    if (result.rows.length === 0) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    const user = result.rows[0];

    // Compare password
    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(401).json({ error: "Invalid username or password" });
    }

    // Create JWT
    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1h" },
    );

    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ----------------------
// JWT Middleware
// ----------------------
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.status(401).json({ error: "No token provided" });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: "Invalid token" });

    req.user = user;
    next();
  });
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ error: "Forbidden: insufficient permissions" });
    }
    next();
  };
}

// ----------------------
// GET all products
// ----------------------
app.get(
  "/products",

  authenticateToken,
  requireRole("admin", "editor", "viewer"),
  async (req, res) => {
    try {
      const sql = `
      SELECT 
        p.id AS product_id,
        p.name,
        p.category,
        p.sku,
        p.price,
        p.stock,
        pi.id AS image_id,
        pi.image_url
      FROM products p
      LEFT JOIN product_images pi ON pi.product_id = p.id
      ORDER BY p.id DESC
    `;

      const result = await db.query(sql);

      const productsMap = {};

      for (const row of result.rows) {
        if (!productsMap[row.product_id]) {
          productsMap[row.product_id] = {
            id: row.product_id,
            name: row.name,
            category: row.category,
            sku: row.sku,
            price: row.price,
            stock: row.stock,
            images: [],
          };
        }

        if (row.image_id) {
          productsMap[row.product_id].images.push({
            id: row.image_id,
            image_url: row.image_url,
          });
        }
      }

      const products = Object.values(productsMap).sort((a, b) => b.id - a.id); // ensure newest first

      res.json(products);
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ----------------------
// GET single product
// ----------------------
app.get(
  "/products/:id",
  authenticateToken,
  requireRole("admin", "editor", "viewer"),
  async (req, res) => {
    const { id } = req.params;

    const product = await db.query("SELECT * FROM products WHERE id = $1", [
      id,
    ]);
    if (product.rows.length === 0)
      return res.status(404).json({ error: "Product not found" });

    const images = await db.query(
      "SELECT id, image_url FROM product_images WHERE product_id = $1",
      [id],
    );

    res.json({
      ...product.rows[0],
      images: images.rows,
    });
  },
);

// ----------------------
// ADD product (protected)
// ----------------------
app.post(
  "/products",
  authenticateToken,
  requireRole("admin", "editor"),
  async (req, res) => {
    const { name, category, sku, price, stock } = req.body;

    if (!name || !category || !sku || price == null || stock == null) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    const sql = `
    INSERT INTO products (name, category, sku, price, stock)
    VALUES ($1, $2, $3, $4, $5)
    RETURNING id
  `;

    try {
      const result = await db.query(sql, [name, category, sku, price, stock]);

      res.json({
        id: result.rows[0].id,
        message: "Product added successfully",
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ----------------------
// UPDATE product (protected)
// ----------------------
app.put(
  "/products/:id",
  authenticateToken,
  requireRole("admin", "editor"),
  async (req, res) => {
    const { id } = req.params;
    const { name, category, sku, price, stock } = req.body;

    const sql = `
    UPDATE products
    SET name = $1, category = $2, sku = $3, price = $4, stock = $5
    WHERE id = $6
    RETURNING *
  `;

    try {
      const result = await db.query(sql, [
        name,
        category,
        sku,
        price,
        stock,
        id,
      ]);

      if (result.rows.length === 0) {
        return res.status(404).json({ error: "Product not found" });
      }

      res.json({
        message: "Product updated successfully",
        product: result.rows[0],
      });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ----------------------
// GET Images for a Product (protected)
// ----------------------
app.get("/products/:id/images", authenticateToken, async (req, res) => {
  const productId = req.params.id;

  try {
    const result = await db.query(
      "SELECT id, image_url FROM product_images WHERE product_id = $1",
      [productId],
    );

    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ----------------------
// ADD Image (protected)
// ----------------------
app.post(
  "/products/:id/images",
  authenticateToken,
  requireRole("admin", "editor", "viewer"),

  async (req, res) => {
    const productId = req.params.id;
    const file = req.file;

    if (!file) return res.status(400).json({ error: "No file uploaded" });

    const fileName = `${Date.now()}-${file.originalname}`;
    const filePath = `products/${productId}/${fileName}`;

    const imageUrl = filePath;

    //  INSERT AND RETURN THE ID
    const inserted = await db.query(
      "INSERT INTO product_images (product_id, image_url) VALUES ($1, $2) RETURNING id",
      [productId, imageUrl],
    );

    const imageId = inserted.rows[0].id;

    res.json({
      message: "Image uploaded",
      id: imageId, // return ID
      imageUrl: imageUrl, // return URL
    });
  },
);
// ----------------------
// DELETE Image (protected)
// ----------------------

app.delete(
  "/products/:productId/images/:imageId",
  authenticateToken,
  requireRole("admin"),
  async (req, res) => {
    const { productId, imageId } = req.params;

    const result = await db.query(
      "SELECT image_url FROM product_images WHERE id = $1 AND product_id = $2",
      [imageId, productId],
    );

    if (result.rows.length === 0)
      return res.status(404).json({ error: "Image not found" });

    await db.query("DELETE FROM product_images WHERE id = $1", [imageId]);

    res.json({ message: "Image deleted" });
  },
);

// ----------------------
// DELETE product (protected)
// ----------------------
app.delete(
  "/products/:id",
  authenticateToken,
  requireRole("admin"),
  async (req, res) => {
    const { id } = req.params;

    try {
      const result = await db.query(
        "DELETE FROM products WHERE id = $1 RETURNING id",
        [id],
      );

      if (result.rows.length === 0) {
        return res.status(404).json({ error: "Product not found" });
      }

      res.json({ message: "Product deleted successfully" });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  },
);

// ----------------------
// Start server
// ----------------------
const PORT = process.env.PORT || 8080;

module.exports = app;
