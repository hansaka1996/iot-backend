const mongoose = require('mongoose');

const sensorDataSchema = new mongoose.Schema({
    machine_id: { type: String, default: 'PRINTER_01' },
    distance:   { type: Number, required: true },
    unit:       { type: String, default: 'cm' },
    timestamp:  { type: Date,   default: Date.now },
});

sensorDataSchema.index({ timestamp: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 7 });
module.exports = mongoose.model('SensorData', sensorDataSchema);
