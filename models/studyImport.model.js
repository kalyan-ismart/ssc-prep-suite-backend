const mongoose = require('mongoose');

// Imports are immutable backups: a browser can retry the same claim without
// replacing either its cloud state or an earlier imported snapshot.
const studyImportSchema = new mongoose.Schema({
  _id: { type: String, required: true },
  owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  state: { type: String, required: true },
}, { timestamps: true, versionKey: false });

module.exports = mongoose.model('StudyImport', studyImportSchema);
