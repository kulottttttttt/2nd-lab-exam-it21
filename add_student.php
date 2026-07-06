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

$error = "";
$success = "";

if(isset($_POST['add'])){
    // Get and sanitize input
    $student_id = Validator::sanitizeString($_POST['student_id'] ?? '');
    $fullname = Validator::sanitizeString($_POST['fullname'] ?? '');
    $email = Validator::sanitizeString($_POST['email'] ?? '');
    $course_id = Validator::sanitizeString($_POST['course_id'] ?? '');

    // INPUT VALIDATION
    if (empty($student_id) || empty($fullname) || empty($email)) {
        $error = "Student ID, Full Name, and Email are required.";
    } else if (!Validator::validateStudentId($student_id)) {
        $error = "Invalid Student ID format.";
    } else if (!Validator::validateName($fullname)) {
        $error = "Invalid Full Name format (letters only).";
    } else if (!Validator::validateEmail($email)) {
        $error = "Invalid email format.";
    } else {
        // Check if student ID already exists
        $check_stmt = $conn->prepare("SELECT id FROM students WHERE student_id=?");
        if (!$check_stmt) {
            error_log("Prepare failed: " . $conn->error);
            $error = "Database error. Please try again.";
        } else {
            $check_stmt->bind_param("s", $student_id);
            $check_stmt->execute();
            $check_result = $check_stmt->get_result();

            if ($check_result->num_rows > 0) {
                $error = "Student ID already exists.";
            } else {
                // SECURE: Use prepared statement with bound parameters
                $stmt = $conn->prepare("INSERT INTO students 
                                       (student_id, fullname, email, course_id, created_by) 
                                       VALUES (?, ?, ?, ?, ?)");
                
                if (!$stmt) {
                    error_log("Prepare failed: " . $conn->error);
                    $error = "Database error. Please try again.";
                } else {
                    $user_id = $_SESSION['user_id'];
                    $stmt->bind_param("ssssi", $student_id, $fullname, $email, $course_id, $user_id);
                    
                    if ($stmt->execute()) {
                        $record_id = $stmt->insert_id;
                        $success = "Student added successfully!";
                        
                        // Log to audit trail
                        $record_data = [
                            'student_id' => $student_id,
                            'fullname' => $fullname,
                            'email' => $email,
                            'course_id' => $course_id
                        ];
                        logCreation($conn, 'students', $record_id, $user_id, $record_data);
                        
                        // Clear form data
                        $student_id = $fullname = $email = $course_id = "";
                    } else {
                        error_log("Execute failed: " . $stmt->error);
                        $error = "Error adding student: " . htmlspecialchars($stmt->error);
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
<title>Add Student</title>
<link rel="stylesheet" href="style.css">
<meta charset="UTF-8">
</head>
<body>

<h2>Add Student</h2>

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
    Student ID: <input type="text" name="student_id" value="<?php echo htmlspecialchars($student_id ?? ''); ?>" maxlength="50" required><br>
    Full Name: <input type="text" name="fullname" value="<?php echo htmlspecialchars($fullname ?? ''); ?>" maxlength="100" required><br>
    Email: <input type="email" name="email" value="<?php echo htmlspecialchars($email ?? ''); ?>" maxlength="100" required><br>
    Course: 
    <select name="course_id">
        <option value="">-- Select Course --</option>
        <?php
        $courses = $conn->query("SELECT course_id, course_name FROM courses");
        if ($courses) {
            while($course = $courses->fetch_assoc()){
                $selected = ($course_id === $course['course_id']) ? 'selected' : '';
                echo '<option value="' . htmlspecialchars($course['course_id']) . '" ' . $selected . '>';
                echo htmlspecialchars($course['course_name']);
                echo '</option>';
            }
        }
        ?>
    </select><br>
    <button name="add">Add</button>
</form>

<a href="dashboard.php">Back to Dashboard</a>

</body>
</html>
