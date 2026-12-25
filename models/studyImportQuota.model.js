const mongoose = require('mongoose');

const schema = new mongoose.Schema({
  _id: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  claims: { type: [String], default: [] },
}, { versionKey: false });

module.exports = mongoose.model('StudyImportQuota', schema);
