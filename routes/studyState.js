const express = require('express');
const mongoose = require('mongoose');
const StudyState = require('../models/studyState.model');
const StudyImport = require('../models/studyImport.model');
const StudyImportQuota = require('../models/studyImportQuota.model');

const STATE_FIELDS = new Set([
  'mockTestHistory', 'topicPerformanceData', 'studyStreak', 'lastStudyDate',
  'goalsDate', 'dailyGoals', 'historyLog', 'bookmarks', 'aiTutorHistory',
  'studyBuddyHistory', 'debateHistory', 'interviewHistory', 'errorLog',
]);

function validState(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)) return false;
  const keys = Object.keys(state);
  if (!keys.length || keys.some((key) => !STATE_FIELDS.has(key))) return false;
  const arrays = ['mockTestHistory', 'dailyGoals', 'historyLog', 'bookmarks', 'aiTutorHistory',
    'studyBuddyHistory', 'debateHistory', 'interviewHistory', 'errorLog'];
  if (arrays.some((key) => key in state && !Array.isArray(state[key]))) return false;
  if ('topicPerformanceData' in state && (!state.topicPerformanceData ||
      typeof state.topicPerformanceData !== 'object' || Array.isArray(state.topicPerformanceData))) return false;
  if ('studyStreak' in state && (!Number.isSafeInteger(state.studyStreak) || state.studyStreak < 0)) return false;
  if (!['lastStudyDate', 'goalsDate'].every((key) => !(key in state) || state[key] === null || typeof state[key] === 'string')) return false;
  const pending = [{ value: state, depth: 0 }];
  let visited = 0;
  while (pending.length) {
    const { value, depth } = pending.pop();
    if (++visited > 50000 || depth > 40) return false;
    if (!value || typeof value !== 'object') continue;
    for (const [key, item] of Object.entries(value)) {
      if (['__proto__', 'prototype', 'constructor'].includes(key)) return false;
      pending.push({ value: item, depth: depth + 1 });
    }
  }
  try { return Buffer.byteLength(JSON.stringify(state), 'utf8') <= 4 * 1024 * 1024; } catch (_) { return false; }
}

function createStudyStateRouter({ StateModel = StudyState, ImportModel = StudyImport, ImportQuotaModel = StudyImportQuota,
  isDatabaseReady = () => mongoose.connection.readyState === 1 } = {}) {
  const router = express.Router();
  router.use((req, res, next) => {
    if (!req.auth?.userId) return res.status(401).json({ error: 'Authentication required.' });
    if (!isDatabaseReady()) return res.status(503).json({ error: 'Study sync is temporarily unavailable.' });
    return next();
  });

  router.get('/', async (req, res, next) => {
    try {
      const record = await StateModel.findById(req.auth.userId).lean();
      return res.json({ revision: record?.revision || 0, state: record ? JSON.parse(record.state) : null,
        appliedImports: record?.appliedImports || [] });
    } catch (error) { return next(error); }
  });

  router.post('/', async (req, res, next) => {
    const { revision, state, importId } = req.body || {};
    if (!Number.isSafeInteger(revision) || revision < 0 || !validState(state) ||
      (importId !== undefined && (typeof importId !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(importId)))) {
      return res.status(400).json({ error: 'Invalid study data or revision.' });
    }
    try {
      if (importId) {
        const archive = await ImportModel.findOne({ _id: `${req.auth.userId}:${importId}`, owner: req.auth.userId }).lean();
        if (!archive) return res.status(400).json({ error: 'Import must be backed up first.' });
      }
      const record = await StateModel.findOneAndUpdate(
        { _id: req.auth.userId, revision, ...(importId ? { appliedImports: { $ne: importId } } : {}) },
        { $set: { state: JSON.stringify(state) }, $inc: { revision: 1 },
          ...(importId ? { $addToSet: { appliedImports: importId } } : {}) },
        { returnDocument: 'after', upsert: revision === 0, setDefaultsOnInsert: false, runValidators: true },
      ).lean();
      if (!record) return res.status(409).json({ error: 'Study data changed on another device.' });
      return res.json({ revision: record.revision });
    } catch (error) {
      if (error?.code === 11000) return res.status(409).json({ error: 'Study data changed on another device.' });
      return next(error);
    }
  });

  router.post('/imports', async (req, res, next) => {
    const { claimId, state } = req.body || {};
    if (typeof claimId !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(claimId) || !validState(state)) {
      return res.status(400).json({ error: 'Invalid imported study data.' });
    }
    try {
      try {
        await ImportQuotaModel.updateOne({ _id: req.auth.userId }, { $setOnInsert: { claims: [] } }, { upsert: true });
      } catch (error) {
        if (error?.code !== 11000) throw error;
      }
      const reservation = await ImportQuotaModel.findOneAndUpdate({
        _id: req.auth.userId,
        $or: [{ claims: claimId }, { $expr: { $lt: [{ $size: '$claims' }, 20] } }],
      }, { $addToSet: { claims: claimId } }, { returnDocument: 'after' });
      if (!reservation) return res.status(429).json({ error: 'Import limit reached. Existing data remains on this device.' });
      try {
        await ImportModel.updateOne(
          { _id: `${req.auth.userId}:${claimId}`, owner: req.auth.userId },
          { $setOnInsert: { owner: req.auth.userId, state: JSON.stringify(state) } }, { upsert: true },
        );
      } catch (error) {
        if (error?.code !== 11000) throw error;
        const existing = await ImportModel.findOne({ _id: `${req.auth.userId}:${claimId}`, owner: req.auth.userId }).lean();
        if (!existing) throw error;
      }
      return res.status(204).end();
    } catch (error) { return next(error); }
  });

  router.get('/imports', async (req, res, next) => {
    try {
      const records = await ImportModel.find({ owner: req.auth.userId }).select('_id createdAt').sort({ createdAt: -1 }).limit(20).lean();
      return res.json({ imports: records.map((record) => ({ id: record._id.split(':').pop(), createdAt: record.createdAt })) });
    } catch (error) { return next(error); }
  });
  router.get('/imports/:claimId', async (req, res, next) => {
    if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(req.params.claimId)) {
      return res.status(400).json({ error: 'Invalid import ID.' });
    }
    try {
      const record = await ImportModel.findOne({ _id: `${req.auth.userId}:${req.params.claimId}`, owner: req.auth.userId }).lean();
      if (!record) return res.status(404).json({ error: 'Imported data not found.' });
      return res.json({ state: JSON.parse(record.state), createdAt: record.createdAt });
    } catch (error) { return next(error); }
  });
  return router;
}

module.exports = { createStudyStateRouter, validState };
