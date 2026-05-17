const jwt  = require('jsonwebtoken');
const User = require('../models/User');

// 🔐 No default secrets — require env vars
const JWT_SECRET     = process.env.JWT_SECRET;
const JWT_EXPIRY     = process.env.JWT_EXPIRY || '24h';
const DEVICE_API_KEY = process.env.DEVICE_API_KEY;

if (!JWT_SECRET || !DEVICE_API_KEY) {
    console.error('❌ Missing JWT_SECRET or DEVICE_API_KEY in environment');
    process.exit(1);
}

function generateToken(user) {
    return jwt.sign(
        { id: user._id, username: user.username, role: user.role },
        JWT_SECRET,
        { expiresIn: JWT_EXPIRY }
    );
}

async function verifyJWT(req, res, next) {
    try {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'No token provided' });
        }
        const token = authHeader.split(' ')[1];
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        if (err.name === 'TokenExpiredError') {
            return res.status(401).json({ error: 'Token expired', code: 'EXPIRED' });
        }
        return res.status(401).json({ error: 'Invalid token' });
    }
}

function verifyDevice(req, res, next) {
    const key = req.headers['x-api-key'];
    if (!key) return res.status(401).json({ error: 'Missing API key' });
    if (key !== DEVICE_API_KEY) {
        console.warn(`⚠️  Invalid API key attempt from ${req.ip}`);
        return res.status(401).json({ error: 'Invalid API key' });
    }
    next();
}

function requireRole(...allowedRoles) {
    return (req, res, next) => {
        if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
        if (!allowedRoles.includes(req.user.role)) {
            return res.status(403).json({
                error: 'Insufficient permissions',
                required: allowedRoles,
                yourRole: req.user.role
            });
        }
        next();
    };
}

const requireAdmin    = requireRole('admin');
const requireOperator = requireRole('admin', 'operator');
const requireViewer   = requireRole('admin', 'operator', 'viewer');

// 🔐 Default admin uses env-defined password (no hardcoded "admin123")
async function ensureDefaultAdmin() {
    try {
        const adminCount = await User.countDocuments({ role: 'admin' });
        if (adminCount === 0) {
            const defaultUsername = process.env.DEFAULT_ADMIN_USERNAME || 'admin';
            const defaultPassword = process.env.DEFAULT_ADMIN_PASSWORD;
            
            if (!defaultPassword || defaultPassword.length < 8) {
                console.error('❌ DEFAULT_ADMIN_PASSWORD must be set and at least 8 chars');
                console.error('   No admin exists yet. Set this in your .env then restart.');
                return;
            }

            const defaultAdmin = new User({
                username: defaultUsername,
                password: defaultPassword,
                fullName: 'System Administrator',
                role: 'admin'
            });
            await defaultAdmin.save();
            console.log('═══════════════════════════════════════════');
            console.log('🔐 DEFAULT ADMIN USER CREATED');
            console.log(`   Username: ${defaultUsername}`);
            console.log('   Password: (from DEFAULT_ADMIN_PASSWORD env var)');
            console.log('   ⚠️  CHANGE PASSWORD AFTER FIRST LOGIN!');
            console.log('═══════════════════════════════════════════');
        }
    } catch (err) {
        console.error('Failed to ensure default admin:', err.message);
    }
}

module.exports = {
    generateToken,
    verifyJWT,
    verifyDevice,
    requireRole,
    requireAdmin,
    requireOperator,
    requireViewer,
    ensureDefaultAdmin,
};
