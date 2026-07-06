<?php
session_start();

// Load security requirements
require_once 'config.php';
require_once 'Validator.php';

if (!defined('SECURE')) {
    http_response_code(403);
    die("Access denied");
}

// Validate session
if(!isset($_SESSION['user'])){
    header("Location: login.php");
    exit();
}

// Check session timeout (30 minutes)
$timeout = SESSION_TIMEOUT;
if (time() - $_SESSION['login_time'] > $timeout) {
    session_destroy();
    header("Location: login.php?message=Session expired");
    exit();
}

// Verify IP hasn't changed (basic session hijacking protection)
if ($_SESSION['ip'] !== $_SERVER['REMOTE_ADDR']) {
    session_destroy();
    header("Location: login.php?message=Session security validation failed");
    exit();
}

// Update last activity time
$_SESSION['login_time'] = time();
?>

<!DOCTYPE html>
<html>
<head>
    <title>Dashboard</title>
    <link rel="stylesheet" href="style.css">
    <meta charset="UTF-8">
    <meta http-equiv="X-UA-Compatible" content="ie=edge">
    <!-- Security: Content Security Policy -->
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline';">
</head>
<body>

<h2>Welcome <?php echo htmlspecialchars($_SESSION['user'], ENT_QUOTES, 'UTF-8'); ?></h2>

<?php
$message = isset($_GET['message']) ? htmlspecialchars($_GET['message'], ENT_QUOTES, 'UTF-8') : '';
$error = isset($_GET['error']) ? htmlspecialchars($_GET['error'], ENT_QUOTES, 'UTF-8') : '';

if ($message): ?>
    <p style="color: green;">✓ <?php echo $message; ?></p>
<?php endif; ?>

<?php if ($error): ?>
    <p style="color: red;">✗ <?php echo $error; ?></p>
<?php endif; ?>

<div style="margin: 20px 0;">
    <a href="add_student.php">Add Student</a> |
    <a href="logout.php">Logout</a>
</div>

<h3>Student List</h3>

<table border="1" style="width: 100%;">
<tr>
    <th>ID</th>
    <th>Student ID</th>
    <th>Full Name</th>
    <th>Email</th>
    <th>Course</th>
    <th>Action</th>
</tr>

<?php
// SECURE: Use prepared statement
$stmt = $conn->prepare("SELECT s.id, s.student_id, s.fullname, s.email, c.course_name 
                        FROM students s 
                        LEFT JOIN courses c ON s.course_id = c.course_id 
                        ORDER BY s.created_at DESC");

if (!$stmt) {
    error_log("Prepare failed: " . $conn->error);
    echo "<tr><td colspan='6'>Error loading students</td></tr>";
} else {
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows === 0) {
        echo "<tr><td colspan='6'>No students found</td></tr>";
    } else {
        while($row = $result->fetch_assoc()){
            // SECURE: HTML escape all output
            $id = htmlspecialchars($row['id'], ENT_QUOTES, 'UTF-8');
            $student_id = htmlspecialchars($row['student_id'], ENT_QUOTES, 'UTF-8');
            $fullname = htmlspecialchars($row['fullname'], ENT_QUOTES, 'UTF-8');
            $email = htmlspecialchars($row['email'], ENT_QUOTES, 'UTF-8');
            $course_name = htmlspecialchars($row['course_name'] ?? 'N/A', ENT_QUOTES, 'UTF-8');
?>
<tr>
    <td><?php echo $id; ?></td>
    <td><?php echo $student_id; ?></td>
    <td><?php echo $fullname; ?></td>
    <td><?php echo $email; ?></td>
    <td><?php echo $course_name; ?></td>
    <td>
        <a href="delete_student.php?id=<?php echo $id; ?>" 
           onclick="return confirm('Are you sure you want to delete this student?');">
            Delete
        </a>
    </td>
</tr>
<?php
        }
    }
    
    $stmt->close();
}
?>

</table>

</body>
</html>
