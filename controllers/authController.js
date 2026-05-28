const User = require('../models/User');
const BlacklistedToken = require('../models/BlacklistedToken');
const jwt = require('jsonwebtoken');

// A reusable tool to create a fresh 15-minute Access Token and a 7-day Refresh Token
const generateTokens = (user) => {
  const accessToken = jwt.sign(
    { id: user._id, role: user.role }, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '15m' }
  );
  const refreshToken = jwt.sign(
    { id: user._id, role: user.role }, process.env.REFRESH_TOKEN_SECRET, { expiresIn: '7d' }
  );
  return { accessToken, refreshToken };
};
exports.register = async (req, res) => {
  try {
    const { email, password, role } = req.body;

    // A. Check if the user already exists in the database
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: 'Email already registered.' });
    }

    // B. Create a new user profile document
    // NOTE: The pre-save hook inside models/User.js will catch this password
    // and scramble it into a secure bcrypt hash automatically before saving!
    const user = new User({ email, password, role });
    await user.save();

    // C. Send back a clean success message
    res.status(201).json({ message: 'Account registration completed successfully.' });
  } catch (error) {
    res.status(500).json({ message: 'Internal server registration failure.', error: error.message });
  }
};
// --- LOGIN LOGIC ---
exports.login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Check if user exists and password is correct
    const user = await User.findOne({ email });
    if (!user || !(await user.comparePassword(password))) {
      return res.status(401).json({ message: 'Wrong email or password.' });
    }

    // 2. Stop them immediately if they are banned
    if (user.isBanned) {
      return res.status(403).json({ message: 'You are banned from this app.' });
    }

    // 3. Update their last login time
    user.lastLogin = new Date().toISOString();

    // 4. Create their new tokens
    const { accessToken, refreshToken } = generateTokens(user);

    // 5. Save the Refresh Token to the database (The Whitelist)
    user.refreshTokens.push(refreshToken);
    await user.save();

    // 6. Put the Refresh Token inside a secure browser cookie
    res.cookie('refreshToken', refreshToken, {
      httpOnly: true, secure: true, sameSite: 'strict', maxAge: 7 * 24 * 60 * 60 * 1000 
    });

    // 7. Send the short-lived Access Token back in the JSON response
    res.json({ accessToken });
  } catch (error) {
    res.status(500).json({ message: 'Server error during login.' });
  }
};

// --- REFRESH TOKEN LOGIC (The most important security piece) ---
exports.refresh = async (req, res) => {
  // 1. Grab the old refresh token from the cookie
  const currentToken = req.cookies.refreshToken;
  if (!currentToken) return res.status(401).json({ message: 'No session found.' });

  try {
    // 2. Verify it mathematically
    const decoded = jwt.verify(currentToken, process.env.REFRESH_TOKEN_SECRET);
    const user = await User.findById(decoded.id);
    
    // Stop them if they don't exist or got banned
    if (!user || user.isBanned) return res.status(403).json({ message: 'Access denied.' });

    // 3. BREACH DETECTION (Very Important!)
    // We check: Is this token in our database whitelist?
    if (!user.refreshTokens.includes(currentToken)) {
      // HACKER DETECTED! Someone used an old token that was already rotated.
      // We wipe the array completely, forcing a logout on all their devices.
      user.refreshTokens = []; 
      await user.save();
      res.clearCookie('refreshToken');
      return res.status(403).json({ message: 'Security Breach! All sessions logged out.' });
    }

    // 4. TOKEN REPLACEMENT (Rotation)
    // Filter out the old token we just used so it can never be used again.
    user.refreshTokens = user.refreshTokens.filter(t => t !== currentToken);

    // 5. Create a brand new pair of tokens
    const { accessToken, refreshToken: newRefreshToken } = generateTokens(user);

    // 6. Save the brand new refresh token to the database whitelist
    user.refreshTokens.push(newRefreshToken);
    await user.save();

    // 7. Replace the old cookie with the new one
    res.cookie('refreshToken', newRefreshToken, {
      httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 7 * 24 * 60 * 60 * 1000
    }); 
    

    // 8. Give them their fresh 15-minute Access Token
    res.json({ accessToken });
  } catch (error) {
    res.status(403).json({ message: 'Refresh session expired. Log in again.' });
  }
};

// --- LOGOUT LOGIC ---
exports.logout = async (req, res) => {
  const currentRefreshToken = req.cookies.refreshToken;
  const authHeader = req.headers.authorization;

  // 1. REMOVE FROM WHITELIST (Kill the long-term session)
  // We find the specific refresh token in the database and pull it out of the array.
  if (currentRefreshToken) {
    try {
      const decoded = jwt.verify(currentRefreshToken, process.env.REFRESH_TOKEN_SECRET);
      await User.findByIdAndUpdate(decoded.id, { $pull: { refreshTokens: currentRefreshToken } });
    } catch (err) {} 
  }

  // 2. ADD TO BLACKLIST (Kill the short-term session)
  // We take the 15-minute Access Token and put it on the Wanted Poster.
  if (authHeader?.startsWith('Bearer ')) {
    const accessToken = authHeader.split(' ')[1];
    try {
      await BlacklistedToken.create({ token: accessToken });
    } catch (err) {} 
  }

  // 3. Delete the cookie from the user's browser
  res.clearCookie('refreshToken', { httpOnly: true, sameSite: 'strict' });
  res.json({ message: 'Logged out completely.' });
};