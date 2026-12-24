const mongoose = require('mongoose');

const Schema = mongoose.Schema;

const moduleSchema = new Schema({
  // Optional so existing records remain intact. New records always set this
  // server-side from the authenticated session.
  owner: { type: Schema.Types.ObjectId, ref: 'User', index: true },
  username: { type: String, required: true },
  description: { type: String, required: true },
  duration: { type: Number, required: true },
  date: { type: Date, required: true },
}, {
  timestamps: true,
});

moduleSchema.index({ owner: 1, date: -1 });

const Module = mongoose.model('Module', moduleSchema);

module.exports = Module;
