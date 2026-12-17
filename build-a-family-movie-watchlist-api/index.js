import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { authenticate } from './middleware/authenticate.js';
import { authorizeModification } from './middleware/authorize.js';
import { findByUsername, getWatchlist, addMovie, updateMovie, deleteMovie } from './utils/db.js';

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || 'secret';

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password are required' });

  const user = findByUsername(username);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const isMatch = await bcrypt.compare(password, user.passwordHash);
  if (!isMatch) return res.status(401).json({ error: 'Invalid credentials' });

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '1h' }
  );
  return res.status(200).json({ token });
});

app.get('/api/watchlist/:userId', authenticate, (req, res) => {
  const list = getWatchlist(Number(req.params.userId));
  if (list === null) return res.status(404).json({ error: 'User not found' });
  return res.status(200).json(list);
});

app.post('/api/watchlist/:userId/movies', authenticate, authorizeModification, (req, res) => {
  const movie = addMovie(Number(req.params.userId), req.body);
  if (!movie) return res.status(404).json({ error: 'User not found' });
  return res.status(201).json(movie);
});

app.put('/api/watchlist/:userId/movies/:movieId', authenticate, authorizeModification, (req, res) => {
  const movie = updateMovie(Number(req.params.userId), Number(req.params.movieId), req.body);
  if (!movie) return res.status(404).json({ error: 'Movie not found' });
  return res.status(200).json(movie);
});

app.delete('/api/watchlist/:userId/movies/:movieId', authenticate, authorizeModification, (req, res) => {
  const ok = deleteMovie(Number(req.params.userId), Number(req.params.movieId));
  if (!ok) return res.status(404).json({ error: 'Movie not found' });
  return res.status(200).json({ message: 'Movie removed' });
});

app.get('/', (req, res) => res.json({ message: 'Family Movie Watchlist API' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log(`Server running on ${PORT}`));
export default app;