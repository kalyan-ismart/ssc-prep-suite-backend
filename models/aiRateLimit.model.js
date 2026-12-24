const mongoose = require('mongoose');

const aiRateLimitSchema = new mongoose.Schema({
  _id: { type: String },
  count: { type: Number, required: true, default: 0 },
  expiresAt: { type: Date, required: true },
}, { versionKey: false });

// MongoDB removes stale buckets automatically. The bucket id includes its
// start time, so expiry is cleanup only and never grants an early retry.
aiRateLimitSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('AiRateLimit', aiRateLimitSchema);
