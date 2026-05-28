const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const adminController = require('../controllers/adminController');
const { verifyToken } = require('../middleware/authMiddleware'); // Import the Guard

// Public Routes (Anyone can click these)
router.post('/register', authController.register);
router.post('/login', authController.login);
router.post('/refresh', authController.refresh);
router.post('/logout', authController.logout);

// Protected Route (Requires a valid Access Token)
router.get('/dashboard', verifyToken, (req, res) => {
  // If the code reaches here, verifyToken already proved they are safe.
  res.json({ message: 'Welcome to your dashboard!' });
});

// Admin Route to ban people
router.post('/ban-user', verifyToken, adminController.toggleBan);

module.exports = router;