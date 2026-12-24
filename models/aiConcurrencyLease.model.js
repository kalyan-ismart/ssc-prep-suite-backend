const mongoose = require('mongoose');

const aiConcurrencyLeaseSchema = new mongoose.Schema({
  _id: { type: String },
  leases: [{
    _id: false,
    id: { type: String, required: true },
    expiresAt: { type: Date, required: true },
  }],
  updatedAt: { type: Date, required: true, default: Date.now },
}, { versionKey: false });

// This single coordination record is retained even when leases expire. Every
// acquisition atomically filters expired entries, so an abandoned request can
// only hold capacity until its bounded expiration time.
module.exports = mongoose.model('AiConcurrencyLease', aiConcurrencyLeaseSchema);
