const User = require('../models/User');

exports.toggleBan = async (req, res) => {
  try {
    const { userId } = req.body;
    const user = await User.findById(userId);

    // Flip the switch. If false, make it true.
    user.isBanned = !user.isBanned;

    // If we just banned them, wipe their active sessions instantly.
    if (user.isBanned) {
      user.refreshTokens = [];
    }

    await user.save();
    res.json({ message: `User ban status is now: ${user.isBanned}` });
  } catch (error) {
    res.status(500).json({ message: 'Error updating ban status.' });
  }
};