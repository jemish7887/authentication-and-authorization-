const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['user', 'admin'], default: 'user' },
  
  // Storing the date as a readable text string (ISO format)
  lastLogin: { type: String, default: () => new Date().toISOString() },
  
  // THE BAN HAMMER: If true, they can never enter the app.
  isBanned: { type: Boolean, default: false },
  
  // THE WHITELIST: A list of active, valid Refresh Tokens for this specific user.
  // If they log in on a phone and a laptop, there will be two tokens here.
  refreshTokens: [String]
});

// This runs automatically right before saving to the database.
// It scrambles (hashes) the password so even you (the developer) can't read it.
userSchema.pre('save', async function () {
  if (!this.isModified('password')) return ; 
  try{
  this.password = await bcrypt.hash(this.password, 12);} 
  catch(error){
    throw error
  }
  
});

// A small tool to check if the password they typed matches the scrambled one in the DB.
userSchema.methods.comparePassword = async function (candidatePassword) {
  return await bcrypt.compare(candidatePassword, this.password);
};

module.exports = mongoose.model('User', userSchema);