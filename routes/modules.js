const express = require('express');
const mongoose = require('mongoose');
const Module = require('../models/module.model');

function requireDB(res) {
  if (mongoose.connection.readyState !== 1) {
    res.status(503).json({ error: 'Database connection offline. Please try again shortly.' });
    return false;
  }
  return true;
}

function isValidObjectId(id) {
  return mongoose.Types.ObjectId.isValid(id) && String(new mongoose.Types.ObjectId(id)) === id;
}

function ownershipFilter(auth, id) {
  const filter = auth?.isAdmin ? {} : { owner: auth?.userId };
  if (id) filter._id = id;
  return filter;
}

function validateModuleInput(body = {}) {
  const description = typeof body.description === 'string' ? body.description.trim() : '';
  const duration = Number(body.duration);
  const date = new Date(body.date);
  if (!description || description.length > 5000) {
    const error = new Error('Description is required and must be 5,000 characters or fewer.');
    error.status = 400;
    throw error;
  }
  if (!Number.isFinite(duration) || duration < 0 || duration > 24 * 60) {
    const error = new Error('Duration must be between 0 and 1,440 minutes.');
    error.status = 400;
    throw error;
  }
  if (Number.isNaN(date.getTime())) {
    const error = new Error('A valid date is required.');
    error.status = 400;
    throw error;
  }
  return { description, duration, date };
}

function createModulesRouter({ ModuleModel = Module } = {}) {
  const router = express.Router();

  router.get('/', async (req, res, next) => {
    if (!requireDB(res)) return;
    try {
      const modules = await ModuleModel.find(ownershipFilter(req.auth)).sort({ date: -1 }).lean();
      return res.json(modules);
    } catch (error) {
      return next(error);
    }
  });

  router.post('/add', async (req, res, next) => {
    if (!requireDB(res)) return;
    try {
      const input = validateModuleInput(req.body);
      if (!req.auth?.userId && !req.auth?.isAdmin) return res.status(401).json({ error: 'Authentication required.' });
      const owner = req.auth.isAdmin && req.body?.owner && isValidObjectId(req.body.owner)
        ? req.body.owner
        : req.auth.userId;
      if (!owner) return res.status(400).json({ error: 'An owner is required for new modules.' });
      const module = await ModuleModel.create({
        owner,
        username: req.auth.isAdmin && typeof req.body?.username === 'string' ? req.body.username.trim() : req.auth.username,
        ...input,
      });
      return res.status(201).json(module);
    } catch (error) {
      return next(error);
    }
  });

  router.get('/:id', async (req, res, next) => {
    if (!requireDB(res)) return;
    if (!isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid module ID format.' });
    try {
      const module = await ModuleModel.findOne(ownershipFilter(req.auth, req.params.id)).lean();
      if (!module) return res.status(404).json({ error: 'Module not found.' });
      return res.json(module);
    } catch (error) {
      return next(error);
    }
  });

  router.delete('/:id', async (req, res, next) => {
    if (!requireDB(res)) return;
    if (!isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid module ID format.' });
    try {
      const module = await ModuleModel.findOneAndDelete(ownershipFilter(req.auth, req.params.id));
      if (!module) return res.status(404).json({ error: 'Module not found.' });
      return res.status(204).end();
    } catch (error) {
      return next(error);
    }
  });

  router.post('/update/:id', async (req, res, next) => {
    if (!requireDB(res)) return;
    if (!isValidObjectId(req.params.id)) return res.status(400).json({ error: 'Invalid module ID format.' });
    try {
      const input = validateModuleInput(req.body);
      const module = await ModuleModel.findOneAndUpdate(
        ownershipFilter(req.auth, req.params.id),
        { $set: input },
        { new: true, runValidators: true },
      );
      if (!module) return res.status(404).json({ error: 'Module not found.' });
      return res.json(module);
    } catch (error) {
      return next(error);
    }
  });

  // Legacy modules predate owner IDs. Only an admin key can explicitly assign
  // one; normal users never receive access to an unowned legacy record.
  router.post('/:id/owner', async (req, res, next) => {
    if (!requireDB(res)) return;
    if (!req.auth?.isAdmin) return res.status(403).json({ error: 'Administrator access required.' });
    if (!isValidObjectId(req.params.id) || !isValidObjectId(req.body?.owner)) {
      return res.status(400).json({ error: 'Valid module and owner IDs are required.' });
    }
    try {
      const module = await ModuleModel.findByIdAndUpdate(
        req.params.id,
        { $set: { owner: req.body.owner } },
        { new: true, runValidators: true },
      );
      if (!module) return res.status(404).json({ error: 'Module not found.' });
      return res.json(module);
    } catch (error) {
      return next(error);
    }
  });

  return router;
}

module.exports = { createModulesRouter, isValidObjectId, ownershipFilter, validateModuleInput };
