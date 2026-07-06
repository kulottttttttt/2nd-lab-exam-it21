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

// Check if admin is logged in (only admin can create users)
if(!isset($_SESSION['user']) || $_SESSION['role'] !== 'admin'){
    http_response_code(403);
    die("Unauthorized: Admin access required");
}

$error = "";
$success = "";

if(isset($_POST['register'])){
    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';
    $password_confirm = $_POST['password_confirm'] ?? '';
    $email = trim($_POST['email'] ?? '');
    $role = $_POST['role'] ?? 'user';

    // VALIDATION
    if (empty($username) || empty($password) || empty($email)) {
        $error = "All fields are required.";
    } else if (!Validator::validateUsername($username)) {
        $error = "Username must be 3-100 alphanumeric characters.";
    } else if (!Validator::validatePassword($password)) {
        $error = "Password must be at least 8 characters with uppercase, lowercase, digit, and special character.";
    } else if ($password !== $password_confirm) {
        $error = "Passwords do not match.";
    } else if (!Validator::validateEmail($email)) {
        $error = "Invalid email format.";
    } else if (!in_array($role, ['admin', 'user'])) {
        $error = "Invalid role.";
    } else {
        // Check if username exists
        $check_stmt = $conn->prepare("SELECT id FROM users WHERE username=?");
        if (!$check_stmt) {
            error_log("Prepare failed: " . $conn->error);
            $error = "Database error. Please try again.";
        } else {
            $check_stmt->bind_param("s", $username);
            $check_stmt->execute();
            $check_result = $check_stmt->get_result();

            if ($check_result->num_rows > 0) {
                $error = "Username already exists.";
            } else {
                // SECURE: Hash password with bcrypt
                $password_hash = password_hash($password, PASSWORD_DEFAULT);

                // Insert user
                $stmt = $conn->prepare("INSERT INTO users (username, password_hash, email, role, status) VALUES (?, ?, ?, ?, 'active')");
                
                if (!$stmt) {
                    error_log("Prepare failed: " . $conn->error);
                    $error = "Database error: " . htmlspecialchars($conn->error);
                } else {
                    $stmt->bind_param("ssss", $username, $password_hash, $email, $role);
                    
                    if ($stmt->execute()) {
                        $success = "User registered successfully!";
                        
                        // Log to audit trail
                        $record_data = [
                            'username' => $username,
                            'email' => $email,
                            'role' => $role
                        ];
                        logCreation($conn, 'users', $stmt->insert_id, $_SESSION['user_id'], $record_data);
                        
                        // Clear form data
                        $username = $password = $password_confirm = $email = "";
                    } else {
                        error_log("Execute failed: " . $stmt->error);
                        $error = "Error registering user: " . htmlspecialchars($stmt->error);
                    }
                    
                    $stmt->close();
                }
            }

            $check_stmt->close();
        }
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Register User</title>
    <link rel="stylesheet" href="style.css">
    <meta charset="UTF-8">
</head>
<body>

<h2>Register New User</h2>

<?php if($error): ?>
    <p style="color: red;">
        <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
    </p>
<?php endif; ?>

<?php if($success): ?>
    <p style="color: green;">
        <?php echo htmlspecialchars($success, ENT_QUOTES, 'UTF-8'); ?>
    </p>
<?php endif; ?>

<form method="POST">
    <label>Username (3-100 alphanumeric characters):</label>
    <input type="text" name="username" value="<?php echo htmlspecialchars($username ?? ''); ?>" required><br>
    
    <label>Email:</label>
    <input type="email" name="email" value="<?php echo htmlspecialchars($email ?? ''); ?>" required><br>
    
    <label>Password (min 8 chars: uppercase, lowercase, digit, special char):</label>
    <input type="password" name="password" required><br>
    
    <label>Confirm Password:</label>
    <input type="password" name="password_confirm" required><br>
    
    <label>Role:</label>
    <select name="role" required>
        <option value="user" <?php echo ($role === 'user') ? 'selected' : ''; ?>>User</option>
        <option value="admin" <?php echo ($role === 'admin') ? 'selected' : ''; ?>>Admin</option>
    </select><br>
    
    <button name="register">Register User</button>
</form>

<p><a href="dashboard.php">Back to Dashboard</a></p>

</body>
</html>
