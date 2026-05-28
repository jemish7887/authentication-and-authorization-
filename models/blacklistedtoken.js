const mongoose = require('mongoose');

const blacklistedTokenSchema = new mongoose.Schema({
  // The exact Access Token string that we want to block
  token: { type: String, required: true, unique: true },
  
  // SELF-DESTRUCT MECHANISM: 
  // MongoDB will automatically delete this token from the database 
  // after 15 minutes. Why? Because the token naturally expires in 15 mins anyway!
  createdAt: { type: Date, default: Date.now, expires: '15m' } 
});

module.exports = mongoose.model('BlacklistedToken', blacklistedTokenSchema);