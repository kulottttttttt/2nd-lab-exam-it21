<?php
/**
 * Secure Configuration File
 * All credentials should come from environment variables in production
 */

// Check if already defined to prevent double definition
if (!defined('DB_HOST')) {
    // Database credentials (should use environment variables in production)
    define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
    define('DB_USER', getenv('DB_USER') ?: 'root');
    define('DB_PASS', getenv('DB_PASS') ?: '');
    define('DB_NAME', getenv('DB_NAME') ?: 'infosec_lab');
    
    // Security constants
    define('SESSION_TIMEOUT', 1800); // 30 minutes
    define('MAX_LOGIN_ATTEMPTS', 5);
    define('LOCKOUT_TIME', 900); // 15 minutes
    define('SECURE', true);
    
    // Create database connection
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    
    // Check connection
    if ($conn->connect_error) {
        // Log error securely (don't show to user)
        error_log("Database connection failed: " . $conn->connect_error);
        die("Database connection error. Please contact support.");
    }
    
    // Set charset to UTF-8
    $conn->set_charset("utf8mb4");
    
    // Set MySQL strict mode
    $conn->query("SET SESSION sql_mode='STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO'");
}

// Prevent direct access to this file
if (!defined('SECURE')) {
    http_response_code(403);
    die("Direct access forbidden");
}
?>
