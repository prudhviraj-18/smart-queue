require('dotenv').config();
const jwt = require('jsonwebtoken');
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
app.post('/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).send('Email and password required');
  try {
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()]);
    const user = result.rows[0];
    const ok = user && await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).send('Wrong email or password');

    const token = jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '1d' });
    res.json({ token });
  } catch (err) {
    console.error(err.message);
    res.status(500).send('Login failed');
  }
});
function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || '').split(' ')[1];
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).send('Please login');
  }
}

app.post('/tokens', auth, async (req, res) => {
  const serviceId = Number((req.body || {}).service_id);
  if (!Number.isInteger(serviceId)) return res.status(400).send('service_id required');
  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [serviceId]);
    const result = await client.query(
      `INSERT INTO tokens (user_id, service_id, token_number)
       SELECT $1::int, $2::int, COALESCE(MAX(token_number), 0) + 1
       FROM tokens WHERE service_id = $2::int AND token_date = CURRENT_DATE
       RETURNING *`,
      [req.user.id, serviceId]
    );
    await client.query('COMMIT');
    res.status(201).json(result.rows[0]);
  } catch (err) {
    if (client) await client.query('ROLLBACK');
    console.error(err.message);
    res.status(500).send('Booking failed');
  } finally {
    if (client) client.release();
  }
});
app.get('/tokens/:id/status', auth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).send('Invalid token id');
  try {
    const mine = await pool.query(
      `SELECT t.*, s.avg_minutes FROM tokens t
       JOIN services s ON s.id = t.service_id
       WHERE t.id = $1 AND t.user_id = $2 AND t.token_date = CURRENT_DATE`,
      [id, req.user.id]
    );
    const t = mine.rows[0];
    if (!t) return res.status(404).send('Token not found');

    let ahead = 0;
    if (t.status === 'waiting') {
      const count = await pool.query(
        `SELECT COUNT(*)::int AS ahead FROM tokens
         WHERE service_id = $1 AND token_date = CURRENT_DATE AND id <> $2
         AND (status = 'serving' OR (status = 'waiting' AND
             (is_emergency > $3 OR (is_emergency = $3 AND token_number < $4))))`,
        [t.service_id, t.id, t.is_emergency, t.token_number]
      );
      ahead = count.rows[0].ahead;
    }
    res.json({
      token_number: t.token_number,
      status: t.status,
      people_ahead: ahead,
      estimated_minutes: ahead * t.avg_minutes
    });
  } catch (err) {
    console.error(err.message);
    res.status(500).send('Status failed');
  }
});
app.listen(5000, () => console.log('http://localhost:5000'));
