// reset-admin.js — Quick script to reset admin password
// Usage: node reset-admin.js
// 
// This deletes the existing admin user so the server will recreate it
// with the password from DEFAULT_ADMIN_PASSWORD on next startup.

const mongoose = require('mongoose');
const User = require('./models/User');
require('dotenv').config();

async function reset() {
    try {
        await mongoose.connect(process.env.MONGO_URI);
        console.log('✅ Connected to MongoDB');
        
        const result = await User.deleteMany({ role: 'admin' });
        console.log(`🗑️  Deleted ${result.deletedCount} admin user(s)`);
        console.log('');
        console.log('Now restart your backend with: node server.js');
        console.log('A new admin will be created with DEFAULT_ADMIN_PASSWORD from .env');
        
        await mongoose.disconnect();
        process.exit(0);
    } catch (err) {
        console.error('❌ Error:', err.message);
        process.exit(1);
    }
}

reset();