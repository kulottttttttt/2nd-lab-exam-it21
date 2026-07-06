<?php
session_start();

// Load security requirements
require_once 'config.php';
require_once 'Validator.php';
require_once 'audit.php';

if (!defined('SECURE')) {
    http_response_code(403);
    die("Access denied");
}

// Check authentication
if(!isset($_SESSION['user'])){
    header("Location: login.php");
    exit();
}

// Check session security
if (time() - $_SESSION['login_time'] > SESSION_TIMEOUT) {
    session_destroy();
    header("Location: login.php?message=Session expired");
    exit();
}

// Verify IP hasn't changed
if ($_SESSION['ip'] !== $_SERVER['REMOTE_ADDR']) {
    session_destroy();
    header("Location: login.php?message=Session security validation failed");
    exit();
}

// Update activity time
$_SESSION['login_time'] = time();

// Check authorization (admin only)
if($_SESSION['role'] !== 'admin'){
    http_response_code(403);
    die("Unauthorized: Admin access required");
}

// Validate ID is numeric (defense in depth)
$id = isset($_GET['id']) ? intval($_GET['id']) : 0;

if ($id <= 0) {
    header("Location: dashboard.php?error=Invalid student ID");
    exit();
}

// Verify student exists and get data for audit log
$verify_stmt = $conn->prepare("SELECT * FROM students WHERE id=?");
if (!$verify_stmt) {
    error_log("Prepare failed: " . $conn->error);
    header("Location: dashboard.php?error=Database error");
    exit();
}

$verify_stmt->bind_param("i", $id);
$verify_stmt->execute();
$verify_result = $verify_stmt->get_result();

if ($verify_result->num_rows === 0) {
    header("Location: dashboard.php?error=Student not found");
    $verify_stmt->close();
    exit();
}

$student = $verify_result->fetch_assoc();
$verify_stmt->close();

// SECURE: Use prepared statement
$stmt = $conn->prepare("DELETE FROM students WHERE id=?");

if (!$stmt) {
    error_log("Prepare failed: " . $conn->error);
    header("Location: dashboard.php?error=Database error");
    exit();
}

// Bind parameter: 'i' means integer
$stmt->bind_param("i", $id);

// Execute query
if ($stmt->execute()) {
    // Log deletion for audit trail
    logDeletion($conn, 'students', $id, $_SESSION['user_id'], $student);
    
    header("Location: dashboard.php?message=Student deleted successfully");
} else {
    error_log("Execute failed: " . $stmt->error);
    header("Location: dashboard.php?error=Error deleting student");
}

$stmt->close();
?>
