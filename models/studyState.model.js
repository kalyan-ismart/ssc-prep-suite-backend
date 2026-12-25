const mongoose = require('mongoose');

// The authenticated user ID is the document key, so ownership is enforced by
// every query without trusting any owner field sent by the browser.
const studyStateSchema = new mongoose.Schema({
  _id: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  revision: { type: Number, required: true, default: 0 },
  state: { type: String, required: true },
  appliedImports: { type: [String], default: [] },
}, { timestamps: true, versionKey: false });

module.exports = mongoose.model('StudyState', studyStateSchema);
