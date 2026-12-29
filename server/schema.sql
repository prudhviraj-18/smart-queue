CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  email VARCHAR(150) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role VARCHAR(10) NOT NULL DEFAULT 'customer'
    CHECK (role IN ('customer', 'staff', 'admin'))
);

CREATE TABLE services (
  id SERIAL PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  avg_minutes INT NOT NULL DEFAULT 10
);

CREATE TABLE tokens (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id),
  service_id INT NOT NULL REFERENCES services(id),
  token_date DATE NOT NULL DEFAULT CURRENT_DATE,
  token_number INT NOT NULL,
  status VARCHAR(10) NOT NULL DEFAULT 'waiting'
    CHECK (status IN ('waiting', 'serving', 'done', 'cancelled')),
  UNIQUE (service_id, token_date, token_number)
);