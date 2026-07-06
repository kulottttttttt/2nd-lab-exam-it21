<?php
/**
 * Database connection file (legacy compatibility)
 * This file is kept for backward compatibility.
 * New code should use config.php directly.
 */

if (!defined('SECURE')) {
    define('SECURE', true);
}

// Load secure configuration
require_once dirname(__FILE__) . '/config.php';

// All database operations now go through config.php
?>
