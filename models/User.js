const mongoose = require('mongoose');
const bcrypt   = require('bcryptjs');

const userSchema = new mongoose.Schema({
    username:  { type: String, required: true, unique: true, trim: true, lowercase: true },
    password:  { type: String, required: true },
    fullName:  { type: String, default: '' },
    role:      { 
        type: String, 
        enum: ['admin', 'operator', 'viewer'], 
        default: 'viewer' 
    },
    isActive:  { type: Boolean, default: true },
    lastLogin: { type: Date, default: null },
    createdAt: { type: Date, default: Date.now },
});

// 🔐 Hash password before saving (only if it's modified)
userSchema.pre('save', async function () {
    if (!this.isModified('password')) return;
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
});

// 🔐 Method to compare password during login
userSchema.methods.comparePassword = async function (candidatePassword) {
    return bcrypt.compare(candidatePassword, this.password);
};

// 🔐 Method to return safe user object (no password)
userSchema.methods.toSafeObject = function () {
    return {
        id:       this._id,
        username: this.username,
        fullName: this.fullName,
        role:     this.role,
        isActive: this.isActive,
        lastLogin: this.lastLogin,
    };
};

module.exports = mongoose.model('User', userSchema);
