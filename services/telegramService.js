const TelegramBot = require('node-telegram-bot-api');
require('dotenv').config();

const token = process.env.TELEGRAM_TOKEN;
const chatId = process.env.MY_CHAT_ID;

// 💡 මෙන්න මේ ලොග් ටික මෙතනට පේස්ට් කරන්න
console.log("---------------------------------------");
console.log("🛠️ Checking Environment Variables...");
console.log("🛠️ Bot Token Loaded:", token ? "YES (Value exists)" : "NO (Check .env file)");
console.log("🛠️ Chat ID Loaded:", chatId ? "YES (Value exists)" : "NO (Check .env file)");
console.log("---------------------------------------");


// බොට් පණගැන්වීම
const bot = new TelegramBot(token, { polling: false });

/**
 * Telegram හරහා ඇලර්ට් පණිවිඩයක් යැවීම
 */
const sendTelegramAlert = (machine, distance, level) => {
    // Markdown වෙනුවට HTML පාවිච්චි කිරීමෙන් Underscore (_) ප්‍රශ්නය විසඳේ
    const message = `<b>🚨 INDUSTRIAL ALERT 🚨</b>\n\n` +
                    `<b>📍 Machine:</b> ${machine}\n` +
                    `<b>📏 Distance:</b> ${distance} cm\n` +
                    `<b>⚠️ Level:</b> ${level}\n\n` +
                    `<i>Please check the dashboard immediately!</i>`;

    bot.sendMessage(chatId, message, { parse_mode: 'HTML' }) // parse_mode එක HTML ලෙස වෙනස් කළා
       .then(() => console.log("📲 Telegram Alert Sent!"))
       .catch(err => {
           console.error("❌ Telegram Error Details:");
           console.error(err.response ? err.response.body : err.message);
       });
};

module.exports = { sendTelegramAlert };