// server.js

// 1. Load the secret keys from the .env file FIRST
require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const cookieParser = require('cookie-parser');

// Import the routes we built earlier
const authRoutes = require('./routes/authRoutes');

const app = express();

// 2. Global Middleware (The front door rules)
app.use(express.json()); // Allows your server to understand JSON data from the frontend
app.use(cookieParser()); // Allows your server to read the secure Refresh Token cookies

// 3. Attach the Routes
// Every route inside authRoutes will now start with /api/auth
// Example: The login route becomes http://localhost:5000/api/auth/login
app.use('/api/auth', authRoutes);

// 4. Connect to the Database
mongoose.connect(process.env.MONGO_URI)
  .then(() => {
    console.log('Connected successfully to MongoDB.');
    
    // 5. Start the Server (Only start listening AFTER the database connects)
    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => {
      console.log(` Secure Authentication Server running on port ${PORT}`);
    });
  })
  .catch((error) => {
    console.error(' Failed to connect to MongoDB:', error.message);
  });