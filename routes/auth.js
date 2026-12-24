const express = require('express');
const mongoose = require('mongoose');
const User = require('../models/user.model');
const {
  createSession,
  hashPassword,
  normalizeUsername,
  validatePassword,
  verifyPassword,
} = require('../lib/auth');

const MAX_ACTIVE_SESSIONS = 5;

function databaseReady() {
  return mongoose.connection.readyState === 1;
}

function publicUser(user) {
  return { id: String(user._id), username: user.username };
}

function findUserForLogin(UserModel, username) {
  return UserModel.findOne({ username }).select('+passwordHash +sessions.tokenHash');
}

function createAuthRouter(requireAuthenticatedUser) {
  const router = express.Router();

  router.post('/register', async (req, res, next) => {
    if (!databaseReady()) return res.status(503).json({ error: 'Registration is temporarily unavailable.' });
    try {
      const username = normalizeUsername(req.body?.username);
      const password = validatePassword(req.body?.password);
      const existing = await User.exists({ username });
      if (existing) return res.status(409).json({ error: 'Unable to create account with those details.' });

      const session = createSession();
      const user = await User.create({
        username,
        passwordHash: await hashPassword(password),
        sessions: [{ tokenHash: session.tokenHash, expiresAt: session.expiresAt }],
      });
      return res.status(201).json({ user: publicUser(user), token: session.token, expiresAt: session.expiresAt });
    } catch (error) {
      if (error?.code === 11000) return res.status(409).json({ error: 'Unable to create account with those details.' });
      return next(error);
    }
  });

  router.post('/login', async (req, res, next) => {
    if (!databaseReady()) return res.status(503).json({ error: 'Login is temporarily unavailable.' });
    try {
      const username = normalizeUsername(req.body?.username);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const user = await findUserForLogin(User, username);
      const valid = user && await verifyPassword(password, user.passwordHash);
      if (!valid) return res.status(401).json({ error: 'Invalid username or password.' });

      const now = new Date();
      const session = createSession(process.env, now);
      user.sessions = user.sessions.filter((entry) => entry.expiresAt > now).slice(-(MAX_ACTIVE_SESSIONS - 1));
      user.sessions.push({ tokenHash: session.tokenHash, expiresAt: session.expiresAt });
      await user.save();
      return res.json({ user: publicUser(user), token: session.token, expiresAt: session.expiresAt });
    } catch (error) {
      return next(error);
    }
  });

  router.get('/me', requireAuthenticatedUser, (req, res) => {
    res.json({ user: { id: req.auth.userId, username: req.auth.username }, expiresAt: req.auth.sessionExpiresAt });
  });

  router.post('/logout', requireAuthenticatedUser, async (req, res, next) => {
    try {
      await User.updateOne({ _id: req.auth.userId }, { $pull: { sessions: { tokenHash: req.auth.tokenHash } } });
      return res.status(204).end();
    } catch (error) {
      return next(error);
    }
  });

  return router;
}

module.exports = { createAuthRouter, findUserForLogin };
