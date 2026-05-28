const jwt = require('jsonwebtoken');
const User = require('../models/User');
const BlacklistedToken = require('../models/BlacklistedToken');

exports.verifyToken = async (req, res, next) => {
  // 1. Did they bring a wristband (Access Token)?
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ message: 'Stop. No token provided.' });
  }

  // Cut out the word "Bearer " to just get the token string
  const token = authHeader.split(' ')[1];

  try {
    // 2. CHECK THE BLACKLIST (The Wanted Poster)
    // Did they log out 5 minutes ago, but try to use their old token anyway?
    const isBlacklisted = await BlacklistedToken.findOne({ token });
    if (isBlacklisted) {
      return res.status(403).json({ message: 'This token was canceled. Please log in.' });
    }

    // 3. CHECK IF IT IS FAKE
    // Does the cryptographic math prove we created this token?
    const decoded = jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);

    // 4. CHECK IF THEY ARE BANNED
    // Let's look up the user in the database to see if they got in trouble.
    const user = await User.findById(decoded.id);
    
    if (user.isBanned) {
      // If they are banned, wipe their whitelist so they can never refresh their session.
      user.refreshTokens = [];
      await user.save();
      return res.status(403).json({ message: 'You are permanently banned.' });
    }

    // 5. SUCCESS! They passed all checks. Let them into the route.
    req.user = decoded; 
    next(); 
  } catch (error) {
    return res.status(403).json({ message: 'Token is expired or fake.' });
  }
};