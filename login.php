<?php
session_start();

// Load configuration and security helpers
require_once 'config.php';
require_once 'Validator.php';
require_once 'audit.php';

if (!defined('SECURE')) {
    http_response_code(403);
    die("Access denied");
}

$error = "";

if(isset($_POST['login'])){
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    // INPUT VALIDATION
    if (empty($username) || empty($password)) {
        $error = "Username and password are required.";
    } else if (!Validator::validateUsername($username)) {
        $error = "Invalid username format.";
    } else {
        // Check if account is locked
        $lock_stmt = $conn->prepare("SELECT id, locked_until FROM users WHERE username=?");
        if (!$lock_stmt) {
            error_log("Prepare failed: " . $conn->error);
            $error = "Database error. Please try again.";
        } else {
            $lock_stmt->bind_param("s", $username);
            $lock_stmt->execute();
            $lock_result = $lock_stmt->get_result();

            if ($lock_result->num_rows > 0) {
                $lock_row = $lock_result->fetch_assoc();
                
                if ($lock_row['locked_until'] !== null) {
                    $now = time();
                    $locked_until = strtotime($lock_row['locked_until']);
                    
                    if ($now < $locked_until) {
                        $minutes_left = ceil(($locked_until - $now) / 60);
                        $error = "Account locked. Try again in $minutes_left minutes.";
                        logLoginAttempt($conn, $username, false);
                    } else {
                        // Unlock account
                        $unlock_stmt = $conn->prepare("UPDATE users SET locked_until=NULL, login_attempts=0 WHERE username=?");
                        if ($unlock_stmt) {
                            $unlock_stmt->bind_param("s", $username);
                            $unlock_stmt->execute();
                            $unlock_stmt->close();
                        }
                    }
                }
            }
            $lock_stmt->close();

            if (empty($error)) {
                // SECURE: Retrieve user with password_hash
                $stmt = $conn->prepare("SELECT id, username, password_hash, role FROM users WHERE username=?");
                
                if (!$stmt) {
                    error_log("Prepare failed: " . $conn->error);
                    $error = "Database error. Please try again.";
                } else {
                    $stmt->bind_param("s", $username);
                    $stmt->execute();
                    $result = $stmt->get_result();

                    if($result->num_rows > 0){
                        $user = $result->fetch_assoc();
                        
                        // SECURE: Verify password using bcrypt
                        if (password_verify($password, $user['password_hash'])) {
                            // Password correct - login successful
                            session_regenerate_id(true);
                            
                            $_SESSION['user'] = $username;
                            $_SESSION['user_id'] = $user['id'];
                            $_SESSION['role'] = $user['role'];
                            $_SESSION['login_time'] = time();
                            $_SESSION['ip'] = $_SERVER['REMOTE_ADDR'];
                            
                            // Reset login attempts and update last login
                            $reset_stmt = $conn->prepare("UPDATE users SET login_attempts=0, last_login=NOW() WHERE username=?");
                            if ($reset_stmt) {
                                $reset_stmt->bind_param("s", $username);
                                $reset_stmt->execute();
                                $reset_stmt->close();
                            }
                            
                            logLoginAttempt($conn, $username, true);
                            header("Location: dashboard.php");
                            exit();
                        } else {
                            // Password incorrect - increment attempts
                            $attempts_stmt = $conn->prepare("SELECT login_attempts FROM users WHERE username=?");
                            if ($attempts_stmt) {
                                $attempts_stmt->bind_param("s", $username);
                                $attempts_stmt->execute();
                                $attempts_result = $attempts_stmt->get_result();
                                $attempts_row = $attempts_result->fetch_assoc();
                                $attempts = $attempts_row['login_attempts'] + 1;
                                $attempts_stmt->close();
                                
                                // Lock account if too many attempts
                                if ($attempts >= MAX_LOGIN_ATTEMPTS) {
                                    $lock_time = date('Y-m-d H:i:s', time() + LOCKOUT_TIME);
                                    $lock_update = $conn->prepare("UPDATE users SET login_attempts=?, locked_until=? WHERE username=?");
                                    if ($lock_update) {
                                        $lock_update->bind_param("iss", $attempts, $lock_time, $username);
                                        $lock_update->execute();
                                        $lock_update->close();
                                    }
                                    $error = "Too many failed attempts. Account locked for 15 minutes.";
                                } else {
                                    $update_stmt = $conn->prepare("UPDATE users SET login_attempts=? WHERE username=?");
                                    if ($update_stmt) {
                                        $update_stmt->bind_param("is", $attempts, $username);
                                        $update_stmt->execute();
                                        $update_stmt->close();
                                    }
                                    $attempts_left = MAX_LOGIN_ATTEMPTS - $attempts;
                                    $error = "Invalid login. ($attempts_left attempts remaining)";
                                }
                            }
                            logLoginAttempt($conn, $username, false);
                        }
                    } else {
                        $error = "Invalid username or password.";
                        logLoginAttempt($conn, $username, false);
                    }
                    
                    $stmt->close();
                }
            }
        }
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
    <link rel="stylesheet" href="style.css">
    <meta charset="UTF-8">
</head>
<body>

<div class="container">
    <h2>Admin Login</h2>

    <?php if($error): ?>
        <p style="color: red;">
            <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
        </p>
    <?php endif; ?>

    <form method="POST">
        <input type="text" name="username" placeholder="Username" required><br>
        <input type="password" name="password" placeholder="Password" required><br>
        <button name="login">Login</button>
    </form>
</div>

</body>
</html>
