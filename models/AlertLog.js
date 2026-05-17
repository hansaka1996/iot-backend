const mongoose = require('mongoose');

const alertLogSchema = new mongoose.Schema({
    machine_id:  { type: String, default: 'PRINTER_01' },
    distance:    { type: Number, required: true },
    unit:        { type: String, default: 'cm' },
    level:       { type: String, enum: ['WARNING', 'CRITICAL'], required: true },
    threshold:   { type: Number, required: true },
    resolved_at: { type: Date,   default: null },
    timestamp:   { type: Date,   default: Date.now },
});

alertLogSchema.index({ timestamp: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 90 });
module.exports = mongoose.model('AlertLog', alertLogSchema);
