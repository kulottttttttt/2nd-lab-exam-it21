<?php
session_start();

// Load security requirements
require_once 'config.php';
require_once 'audit.php';

if (!defined('SECURE')) {
    http_response_code(403);
    die("Access denied");
}

// Verify user is authenticated before logout
if(!isset($_SESSION['user'])){
    header("Location: login.php");
    exit();
}

// Log logout event for audit
$username = $_SESSION['user'];
logAuditAction($conn, 'LOGOUT', 'users', $_SESSION['user_id'] ?? null, $_SESSION['user_id'] ?? null, null, ['username' => $username]);

// Unset all session variables
$_SESSION = array();

// Destroy session cookie
if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params["path"], $params["domain"],
        $params["secure"], $params["httponly"]
    );
}

// Destroy session
session_destroy();

// Redirect to login page with confirmation
header("Location: login.php?message=Logged out successfully");
exit();
?>
