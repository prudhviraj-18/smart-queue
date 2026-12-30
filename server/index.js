require('dotenv').config();
const bcrypt = require('bcryptjs');
const express = require('express');
const { Pool } = require('pg');

const app = express();
const pool = new Pool();
app.use(express.json());

app.get('/', (req, res) => res.send('Smart Queue server running'));

app.get('/db-test', async (req, res) => {
  try {
    const result = await pool.query('SELECT NOW()');
    res.send('Database connected: ' + result.rows[0].now);
  } catch (err) {
    console.error(err.message);
    res.status(500).send('Database connection failed');
  }
});

app.post('/signup', async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password || password.length < 8) {
    return res.status(400).send('Name, email, 8+ character password required');
  }
  try {
    const hash = await bcrypt.hash(password, 10);
    await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3)',
      [name, email.toLowerCase(), hash]
    );
    res.status(201).send('Signup successful');
  } catch (err) {
    if (err.code === '23505') return res.status(409).send('Email already exists');
    console.error(err.message);
    res.status(500).send('Signup failed');
  }
});

app.listen(5000, () => console.log('http://localhost:5000'));