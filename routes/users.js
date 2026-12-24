const router = require('express').Router();
const mongoose = require('mongoose');
let User = require('../models/user.model');
const { hashPassword, normalizeUsername, validatePassword } = require('../lib/auth');

// Gets all users
router.route('/').get(async (req, res) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.json([]);
    }
    const users = await User.find().select('_id username createdAt updatedAt').sort({ username: 1 }).lean();
    res.json(users);
  } catch (err) {
    console.error('Error fetching users:', err.message);
    res.status(500).json({ error: 'Failed to fetch users: ' + err.message });
  }
});

// Adds a new user
router.route('/add').post(async (req, res) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(503).json({ error: 'Database connection offline. Please try again shortly.' });
    }

    const username = normalizeUsername(req.body?.username);
    const password = validatePassword(req.body?.password);

    // Check for duplicate username before saving
    const existing = await User.findOne({ username: username });
    if (existing) {
      return res.status(409).json({ error: `Username '${username}' already exists. Please choose a different one.` });
    }

    const newUser = new User({ username, passwordHash: await hashPassword(password) });
    await newUser.save();
    res.json('User added!');
  } catch (err) {
    console.error('Error adding user:', err.message);

    // Handle MongoDB duplicate key error (race condition)
    if (err.code === 11000) {
      return res.status(409).json({ error: 'Username already exists. Please choose a different one.' });
    }

    res.status(400).json({ error: 'Failed to add user: ' + err.message });
  }
});

// Admin-only because this router is mounted behind requireAdminApiKey.
// Resets all sessions so a previous session cannot survive a password reset.
router.route('/:id/password').post(async (req, res) => {
  try {
    if (mongoose.connection.readyState !== 1) {
      return res.status(503).json({ error: 'Database connection offline. Please try again shortly.' });
    }
    if (!mongoose.Types.ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ error: 'Invalid user ID format.' });
    }
    const password = validatePassword(req.body?.password);
    const user = await User.findByIdAndUpdate(
      req.params.id,
      { $set: { passwordHash: await hashPassword(password), sessions: [] } },
      { new: true, runValidators: true },
    );
    if (!user) return res.status(404).json({ error: 'User not found.' });
    return res.status(204).end();
  } catch (err) {
    console.error('Error resetting user password:', err.message);
    return res.status(err.status || 400).json({ error: err.status ? err.message : 'Failed to reset password.' });
  }
});

module.exports = router;
