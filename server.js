const express     = require('express');
const mongoose    = require('mongoose');
const cors        = require('cors');
const http        = require('http');
const helmet      = require('helmet');
const rateLimit   = require('express-rate-limit');
const { Server }  = require('socket.io');
require('dotenv').config();

// Models
const SensorData = require('./models/SensorData');
const AlertLog   = require('./models/AlertLog');
const User       = require('./models/User');

// Services
const { sendTelegramAlert } = require('./services/telegramService');

// Auth middleware
const {
    generateToken,
    verifyJWT,
    verifyDevice,
    requireAdmin,
    requireOperator,
    requireViewer,
    ensureDefaultAdmin,
} = require('./middleware/auth');

// ═══════════════════════════════════════════
// 🔐 ENVIRONMENT VALIDATION
// ═══════════════════════════════════════════
const requiredEnvVars = ['MONGO_URI', 'JWT_SECRET', 'DEVICE_API_KEY'];
const missingVars = requiredEnvVars.filter(v => !process.env[v]);
if (missingVars.length > 0) {
    console.error('❌ Missing required env vars:', missingVars.join(', '));
    process.exit(1);
}

// 🔐 Warn about insecure defaults
if (process.env.JWT_SECRET && process.env.JWT_SECRET.length < 32) {
    console.warn('⚠️  JWT_SECRET should be at least 32 characters!');
}
if (process.env.JWT_SECRET === 'change-me-in-production-please') {
    console.error('❌ JWT_SECRET is still the default! Change it immediately!');
    process.exit(1);
}

// ═══════════════════════════════════════════
// APP & SERVER SETUP
// ═══════════════════════════════════════════
const app    = express();
const server = http.createServer(app);

// 🔐 CORS — strict whitelist instead of wildcard
const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'http://localhost:5173').split(',').map(s => s.trim());
console.log('🔐 Allowed CORS origins:', allowedOrigins);

const corsOptions = {
    origin: (origin, callback) => {
        // Allow requests with no origin (mobile apps, curl, Pico)
        if (!origin) return callback(null, true);
        if (allowedOrigins.includes(origin)) return callback(null, true);
        callback(new Error(`CORS blocked: ${origin}`));
    },
    credentials: true,
};

const io = new Server(server, {
    cors: corsOptions,
    pingTimeout: 60000,
    pingInterval: 25000,
});

// 🔐 Security middleware
app.use(helmet({
    contentSecurityPolicy: false, // Allow API calls from frontend
    crossOriginResourcePolicy: { policy: 'cross-origin' },
}));
app.use(cors(corsOptions));
app.use(express.json({ limit: '10kb' })); // 🔐 Limit body size to prevent DoS

// 🔐 Trust proxy (needed for Render/Vercel rate limiting to get real IP)
app.set('trust proxy', 1);

// ═══════════════════════════════════════════
// 🔐 RATE LIMITING
// ═══════════════════════════════════════════

// Strict limit on login attempts (prevent brute force)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,  // 15 minutes
    max: 5,                     // 5 attempts per IP per window
    message: { error: 'Too many login attempts. Try again in 15 minutes.' },
    standardHeaders: true,
    legacyHeaders: false,
});

// Moderate limit on data ingestion (Pico sends every 2s = 30/min)
const dataLimiter = rateLimit({
    windowMs: 60 * 1000,        // 1 minute
    max: 60,                    // 60 requests per minute (allows Pico + buffer)
    message: { error: 'Rate limit exceeded' },
    standardHeaders: true,
    legacyHeaders: false,
});

// General API limit
const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
});

app.use('/api/', apiLimiter);

// ═══════════════════════════════════════════
// CONFIGURATIONS
// ═══════════════════════════════════════════
const CRITICAL_THRESHOLD   = 10;
const WARNING_THRESHOLD    = 25;
const SUPPRESS_DURATION_MS = 60000;

let alarmState = {
    suppressed: false,
    suppressedAt: null,
    suppressedUntil: null
};

function checkAlarmExpiration() {
    if (alarmState.suppressed && Date.now() > alarmState.suppressedUntil) {
        alarmState = { suppressed: false, suppressedAt: null, suppressedUntil: null };
        console.log('🔔 Alarm suppression expired, auto-resumed');
        io.emit('alarm-resumed', alarmState);
        return true;
    }
    return false;
}

// ═══════════════════════════════════════════
// DATABASE
// ═══════════════════════════════════════════
mongoose.connect(process.env.MONGO_URI)
    .then(async () => {
        console.log('✅ MongoDB Connected!');
        await ensureDefaultAdmin();
    })
    .catch(err => console.error('❌ MongoDB Error:', err));

// ═══════════════════════════════════════════
// HEALTH CHECK + STORAGE MONITORING (for Render uptime + capacity tracking)
// ═══════════════════════════════════════════

const FREE_TIER_LIMIT_MB = 512;
const WARN_THRESHOLD_PCT  = 80;
const CRITICAL_THRESHOLD_PCT = 95;

app.get('/health', async (req, res) => {
    try {
        // Basic health info
        const health = {
            status: 'ok',
            uptime: Math.floor(process.uptime()),
            mongo: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
            timestamp: new Date().toISOString(),
        };

        // Add storage stats if MongoDB connected
        if (mongoose.connection.readyState === 1) {
            try {
                const stats = await mongoose.connection.db.stats();
                const dataMB    = stats.dataSize / (1024 * 1024);
                const indexMB   = stats.indexSize / (1024 * 1024);
                const storageMB = stats.storageSize / (1024 * 1024);
                const totalMB   = dataMB + indexMB;
                const percentUsed = (totalMB / FREE_TIER_LIMIT_MB) * 100;

                // Get document counts per collection
                const sensorCount = await SensorData.estimatedDocumentCount();
                const alertCount  = await AlertLog.estimatedDocumentCount();
                const userCount   = await User.estimatedDocumentCount();

                let storageStatus = 'healthy';
                if (percentUsed >= CRITICAL_THRESHOLD_PCT) storageStatus = 'critical';
                else if (percentUsed >= WARN_THRESHOLD_PCT) storageStatus = 'warning';

                health.storage = {
                    status: storageStatus,
                    used: {
                        dataMB:    +dataMB.toFixed(2),
                        indexMB:   +indexMB.toFixed(2),
                        totalMB:   +totalMB.toFixed(2),
                        storageMB: +storageMB.toFixed(2),
                    },
                    limit: {
                        freeTierMB: FREE_TIER_LIMIT_MB,
                        percentUsed: +percentUsed.toFixed(2),
                        remainingMB: +(FREE_TIER_LIMIT_MB - totalMB).toFixed(2),
                    },
                    documents: {
                        sensorReadings: sensorCount,
                        alerts:         alertCount,
                        users:          userCount,
                    },
                    thresholds: {
                        warningAt:  `${WARN_THRESHOLD_PCT}%`,
                        criticalAt: `${CRITICAL_THRESHOLD_PCT}%`,
                    },
                };

                // Console warning if approaching limit
                if (storageStatus === 'critical') {
                    console.warn(`🚨 STORAGE CRITICAL: ${percentUsed.toFixed(1)}% of ${FREE_TIER_LIMIT_MB}MB used`);
                } else if (storageStatus === 'warning') {
                    console.warn(`⚠️  Storage warning: ${percentUsed.toFixed(1)}% of ${FREE_TIER_LIMIT_MB}MB used`);
                }
            } catch (err) {
                health.storage = { status: 'error', error: err.message };
            }
        }

        res.json(health);
    } catch (err) {
        res.status(500).json({ status: 'error', error: err.message });
    }
});

// 🆕 Lightweight storage-only endpoint (for dashboard widget)
app.get('/api/storage', verifyJWT, requireViewer, async (req, res) => {
    try {
        const stats = await mongoose.connection.db.stats();
        const dataMB  = stats.dataSize / (1024 * 1024);
        const indexMB = stats.indexSize / (1024 * 1024);
        const totalMB = dataMB + indexMB;
        const percentUsed = (totalMB / FREE_TIER_LIMIT_MB) * 100;

        const sensorCount = await SensorData.estimatedDocumentCount();
        const alertCount  = await AlertLog.estimatedDocumentCount();

        res.json({
            totalMB:     +totalMB.toFixed(2),
            limitMB:     FREE_TIER_LIMIT_MB,
            percentUsed: +percentUsed.toFixed(2),
            remainingMB: +(FREE_TIER_LIMIT_MB - totalMB).toFixed(2),
            sensorCount,
            alertCount,
            timestamp:   new Date().toISOString(),
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ═══════════════════════════════════════════
// ALERT LOGGING
// ═══════════════════════════════════════════
async function handleAlertLogging(distance, machine_id, socketIo) {
    let level = null;
    if (distance > 0 && distance < CRITICAL_THRESHOLD) level = 'CRITICAL';
    else if (distance > 0 && distance < WARNING_THRESHOLD) level = 'WARNING';
    if (!level) return;

    if (level === 'CRITICAL' && !alarmState.suppressed) {
        sendTelegramAlert(machine_id, distance, level);
    } else if (level === 'CRITICAL' && alarmState.suppressed) {
        console.log('🔕 Critical alert Telegram suppressed (alarm muted)');
    }

    try {
        const alert = new AlertLog({
            machine_id, distance, level,
            threshold: (level === 'CRITICAL' ? CRITICAL_THRESHOLD : WARNING_THRESHOLD)
        });
        await alert.save();
        socketIo.emit('alert-logged', alert);
    } catch (err) {
        console.error('Database Save Error (Alert):', err.message);
    }
}

// ═══════════════════════════════════════════
// 🔐 AUTH ROUTES
// ═══════════════════════════════════════════

app.post('/api/auth/login', loginLimiter, async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ error: 'Username and password required' });
        }

        const user = await User.findOne({ username: username.toLowerCase() });
        if (!user) return res.status(401).json({ error: 'Invalid credentials' });
        if (!user.isActive) return res.status(403).json({ error: 'Account disabled' });

        const isMatch = await user.comparePassword(password);
        if (!isMatch) return res.status(401).json({ error: 'Invalid credentials' });

        user.lastLogin = new Date();
        await user.save();

        const token = generateToken(user);
        console.log(`🔐 Login: ${user.username} (${user.role}) from ${req.ip}`);

        res.json({ token, user: user.toSafeObject() });
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ error: 'Login failed' });
    }
});

app.get('/api/auth/me', verifyJWT, async (req, res) => {
    try {
        const user = await User.findById(req.user.id);
        if (!user) return res.status(404).json({ error: 'User not found' });
        res.json({ user: user.toSafeObject() });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/auth/change-password', verifyJWT, async (req, res) => {
    try {
        const { currentPassword, newPassword } = req.body;
        if (!currentPassword || !newPassword) {
            return res.status(400).json({ error: 'Both passwords required' });
        }
        if (newPassword.length < 8) {
            return res.status(400).json({ error: 'New password must be at least 8 characters' });
        }

        const user = await User.findById(req.user.id);
        const isMatch = await user.comparePassword(currentPassword);
        if (!isMatch) return res.status(401).json({ error: 'Current password is incorrect' });

        user.password = newPassword;
        await user.save();
        console.log(`🔐 Password changed: ${user.username}`);

        res.json({ message: 'Password changed successfully' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ═══════════════════════════════════════════
// 🔐 USER MANAGEMENT (Admin only)
// ═══════════════════════════════════════════

app.get('/api/users', verifyJWT, requireAdmin, async (req, res) => {
    try {
        const users = await User.find().sort({ createdAt: -1 });
        res.json(users.map(u => u.toSafeObject()));
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/users', verifyJWT, requireAdmin, async (req, res) => {
    try {
        const { username, password, fullName, role } = req.body;
        if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
        if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
        if (!['admin', 'operator', 'viewer'].includes(role)) return res.status(400).json({ error: 'Invalid role' });

        const existing = await User.findOne({ username: username.toLowerCase() });
        if (existing) return res.status(409).json({ error: 'Username already exists' });

        const newUser = new User({ username, password, fullName, role });
        await newUser.save();
        console.log(`🔐 User created: ${newUser.username} (${newUser.role}) by ${req.user.username}`);

        res.status(201).json(newUser.toSafeObject());
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.patch('/api/users/:id/toggle-active', verifyJWT, requireAdmin, async (req, res) => {
    try {
        const user = await User.findById(req.params.id);
        if (!user) return res.status(404).json({ error: 'User not found' });
        if (user._id.toString() === req.user.id) return res.status(400).json({ error: 'Cannot disable yourself' });
        user.isActive = !user.isActive;
        await user.save();
        res.json(user.toSafeObject());
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/users/:id', verifyJWT, requireAdmin, async (req, res) => {
    try {
        if (req.params.id === req.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
        const user = await User.findByIdAndDelete(req.params.id);
        if (!user) return res.status(404).json({ error: 'User not found' });
        console.log(`🔐 User deleted: ${user.username}`);
        res.json({ message: 'User deleted' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ═══════════════════════════════════════════
// 📡 SENSOR DATA (Pico API key + rate limited)
// ═══════════════════════════════════════════

app.post('/api/data', dataLimiter, verifyDevice, async (req, res) => {
    try {
        const { distance, machine_id = 'PRINTER_01' } = req.body;

        // 🔐 Input validation
        if (typeof distance !== 'number' || distance < 0 || distance > 1000) {
            return res.status(400).json({ error: 'Invalid distance value' });
        }
        if (typeof machine_id !== 'string' || machine_id.length > 50) {
            return res.status(400).json({ error: 'Invalid machine_id' });
        }

        const timestamp = new Date();

        io.emit('sensor-update', { distance, machine_id, timestamp });

        const newData = new SensorData({ distance, machine_id, timestamp });
        newData.save().catch(err => console.error("DB Save Error:", err.message));

        handleAlertLogging(distance, machine_id, io);
        checkAlarmExpiration();

        res.status(201).json({
            message: 'Success',
            alarm_suppressed: alarmState.suppressed,
            suppressed_until: alarmState.suppressedUntil
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/data', verifyJWT, requireViewer, async (req, res) => {
    try {
        const limit = Math.min(parseInt(req.query.limit) || 30, 200);
        const data = await SensorData.find().sort({ timestamp: -1 }).limit(limit);
        res.json(data);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/alerts', verifyJWT, requireViewer, async (req, res) => {
    try {
        const alerts = await AlertLog.find().sort({ timestamp: -1 }).limit(50);
        res.json(alerts);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ═══════════════════════════════════════════
// 🔕 ALARM CONTROL
// ═══════════════════════════════════════════

app.post('/api/alarm/suppress', verifyJWT, requireOperator, (req, res) => {
    const now = Date.now();
    alarmState = { suppressed: true, suppressedAt: now, suppressedUntil: now + SUPPRESS_DURATION_MS };
    console.log(`🔕 Alarm suppressed by ${req.user.username}`);
    io.emit('alarm-suppressed', alarmState);
    res.json({ success: true, message: 'Alarm suppressed', ...alarmState });
});

app.post('/api/alarm/resume', verifyJWT, requireOperator, (req, res) => {
    alarmState = { suppressed: false, suppressedAt: null, suppressedUntil: null };
    console.log(`🔔 Alarm resumed by ${req.user.username}`);
    io.emit('alarm-resumed', alarmState);
    res.json({ success: true, message: 'Alarm resumed' });
});

app.get('/api/alarm/state', verifyJWT, requireViewer, (req, res) => {
    checkAlarmExpiration();
    res.json(alarmState);
});

// ═══════════════════════════════════════════
// SOCKET.IO
// ═══════════════════════════════════════════
io.on('connection', (socket) => {
    console.log(`🔌 Client connected: ${socket.id}`);
    socket.emit('alarm-state', alarmState);
});

// ═══════════════════════════════════════════
// 🔐 GLOBAL ERROR HANDLER (don't leak stack traces)
// ═══════════════════════════════════════════
app.use((err, req, res, next) => {
    console.error('❌ Server error:', err.message);
    if (err.message && err.message.startsWith('CORS blocked:')) {
        return res.status(403).json({ error: 'CORS policy violation' });
    }
    res.status(500).json({ error: 'Internal server error' });
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 Server running on port ${PORT}`);
    console.log(`🌍 Environment: ${process.env.NODE_ENV || 'development'}`);
});