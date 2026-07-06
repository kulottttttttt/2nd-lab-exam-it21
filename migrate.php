#!/usr/bin/env php
<?php
/**
 * Database Migration & Setup Script
 * 
 * This script performs all necessary setup tasks for the secure implementation:
 * 1. Validates environment
 * 2. Backs up existing database
 * 3. Creates new secure schema
 * 4. Migrates existing data
 * 5. Creates initial admin user
 * 6. Sets up backup directories
 * 
 * Usage: php migrate.php
 */

echo "═══════════════════════════════════════════════════════════════\n";
echo "   Information Security Lab - Database Migration Script\n";
echo "═══════════════════════════════════════════════════════════════\n\n";

// Configuration
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'infosec_lab');

// Color codes for output
define('GREEN', "\033[92m");
define('RED', "\033[91m");
define('YELLOW', "\033[93m");
define('RESET', "\033[0m");
define('BOLD', "\033[1m");

$errors = [];
$warnings = [];

// ===== Step 1: Validate PHP Version =====
echo "Step 1: Validating environment...\n";

if (version_compare(PHP_VERSION, '7.2.0', '<')) {
    $errors[] = "PHP 7.2.0 or higher required (current: " . PHP_VERSION . ")";
} else {
    echo "  " . GREEN . "✓" . RESET . " PHP version: " . PHP_VERSION . "\n";
}

// Check required functions
$required_functions = ['password_hash', 'json_encode', 'mysqli_connect'];
foreach ($required_functions as $func) {
    if (!function_exists($func)) {
        $errors[] = "Required function not available: $func";
    }
}

if (empty($errors)) {
    echo "  " . GREEN . "✓" . RESET . " All required PHP functions available\n";
}

// ===== Step 2: Check Database Connection =====
echo "\nStep 2: Checking database connection...\n";

$conn = @mysqli_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME);

if (!$conn) {
    $errors[] = "Cannot connect to database: " . mysqli_connect_error();
    echo "  " . RED . "✗" . RESET . " Connection failed: " . mysqli_connect_error() . "\n";
} else {
    echo "  " . GREEN . "✓" . RESET . " Connected to " . DB_NAME . " on " . DB_HOST . "\n";
    
    // Check if tables exist
    $result = $conn->query("SHOW TABLES LIKE 'students'");
    if ($result && $result->num_rows > 0) {
        echo "  " . YELLOW . "⚠" . RESET . " Existing database detected\n";
        $warnings[] = "Existing database found - will create backup";
    }
}

// ===== Step 3: Backup Existing Database =====
if (!empty($warnings)) {
    echo "\nStep 3: Creating backup of existing database...\n";
    
    $backup_file = dirname(__FILE__) . '/backup_' . date('Y-m-d_H-i-s') . '.sql';
    $command = sprintf(
        'mysqldump -h %s -u %s%s %s > %s',
        escapeshellarg(DB_HOST),
        escapeshellarg(DB_USER),
        DB_PASS ? ' -p' . escapeshellarg(DB_PASS) : '',
        escapeshellarg(DB_NAME),
        escapeshellarg($backup_file)
    );
    
    $output = [];
    $return_var = 0;
    exec($command, $output, $return_var);
    
    if ($return_var === 0 && file_exists($backup_file)) {
        echo "  " . GREEN . "✓" . RESET . " Backup created: " . basename($backup_file) . "\n";
        echo "  " . YELLOW . "ℹ" . RESET . " Backup location: " . $backup_file . "\n";
    } else {
        $warnings[] = "Could not create automatic backup - consider manual backup";
        echo "  " . YELLOW . "⚠" . RESET . " Automatic backup failed\n";
    }
}

// ===== Step 4: Create New Schema =====
echo "\nStep 4: Creating new database schema...\n";

if (!empty($errors)) {
    echo RED . "✗ Setup cannot continue due to errors:\n";
    foreach ($errors as $error) {
        echo "  - $error\n";
    }
    echo RESET;
    exit(1);
}

// Read SQL migration file
$sql_file = dirname(__FILE__) . '/infosec_lab_secure.sql';
if (!file_exists($sql_file)) {
    $errors[] = "Migration file not found: $sql_file";
    echo "  " . RED . "✗" . RESET . " Migration file not found\n";
    exit(1);
}

$sql = file_get_contents($sql_file);

// Execute migration
if ($conn->multi_query($sql)) {
    // Process all results
    do {
        if ($result = $conn->store_result()) {
            $result->free();
        }
    } while ($conn->next_result());
    
    echo "  " . GREEN . "✓" . RESET . " Schema created successfully\n";
} else {
    $errors[] = "Schema creation failed: " . $conn->error;
    echo "  " . RED . "✗" . RESET . " Schema creation failed: " . $conn->error . "\n";
    exit(1);
}

// ===== Step 5: Create Directories =====
echo "\nStep 5: Setting up required directories...\n";

$dirs_to_create = [
    dirname(__FILE__) . '/backups' => 0700,
];

foreach ($dirs_to_create as $dir => $perms) {
    if (!is_dir($dir)) {
        if (mkdir($dir, $perms, true)) {
            echo "  " . GREEN . "✓" . RESET . " Created directory: " . basename($dir) . "\n";
        } else {
            $warnings[] = "Could not create directory: $dir";
            echo "  " . YELLOW . "⚠" . RESET . " Could not create directory: " . basename($dir) . "\n";
        }
    } else {
        echo "  " . GREEN . "✓" . RESET . " Directory exists: " . basename($dir) . "\n";
    }
}

// ===== Step 6: Create Initial Admin User =====
echo "\nStep 6: Setting up initial admin user...\n";

echo "Enter admin password (or press Enter for: Admin@123): ";
$stdin = fopen('php://stdin', 'r');
$admin_password = trim(fgets($stdin)) ?: 'Admin@123';
fclose($stdin);

// Validate password strength
if (strlen($admin_password) < 8) {
    $warnings[] = "Admin password should be at least 8 characters";
    echo "  " . YELLOW . "⚠" . RESET . " Password is shorter than recommended (8+ chars)\n";
}

$admin_hash = password_hash($admin_password, PASSWORD_DEFAULT);

// Check if admin exists
$check = $conn->query("SELECT id FROM users WHERE username='admin' LIMIT 1");
if ($check->num_rows > 0) {
    echo "  " . YELLOW . "⚠" . RESET . " Admin user already exists\n";
    echo "Current admin password: " . $admin_password . "\n";
} else {
    $stmt = $conn->prepare("INSERT INTO users (username, password_hash, email, role, status) VALUES (?, ?, ?, 'admin', 'active')");
    if (!$stmt) {
        $errors[] = "Could not create admin user: " . $conn->error;
        echo "  " . RED . "✗" . RESET . " Failed to create admin user\n";
    } else {
        $username = 'admin';
        $email = 'admin@example.com';
        $stmt->bind_param("sss", $username, $admin_hash, $email);
        
        if ($stmt->execute()) {
            echo "  " . GREEN . "✓" . RESET . " Admin user created\n";
            echo "     Username: admin\n";
            echo "     Password: " . $admin_password . "\n";
            echo "     Email: admin@example.com\n";
        } else {
            $errors[] = "Admin insertion failed: " . $stmt->error;
            echo "  " . RED . "✗" . RESET . " Admin creation failed\n";
        }
        $stmt->close();
    }
}

// ===== Step 7: Verify Installation =====
echo "\nStep 7: Verifying installation...\n";

$tables_check = [
    'users' => 0,
    'students' => 0,
    'courses' => 0,
    'audit_log' => 0,
];

$result = $conn->query("SHOW TABLES");
while ($row = $result->fetch_row()) {
    if (isset($tables_check[$row[0]])) {
        $tables_check[$row[0]] = 1;
    }
}

$all_tables_exist = true;
foreach ($tables_check as $table => $exists) {
    if ($exists) {
        echo "  " . GREEN . "✓" . RESET . " Table exists: $table\n";
    } else {
        echo "  " . RED . "✗" . RESET . " Table missing: $table\n";
        $all_tables_exist = false;
    }
}

// ===== Summary =====
echo "\n" . BOLD . "═══════════════════════════════════════════════════════════════" . RESET . "\n";
echo "Migration Summary:\n";

if (!empty($errors)) {
    echo "\n" . RED . BOLD . "Errors (" . count($errors) . "):" . RESET . "\n";
    foreach ($errors as $error) {
        echo "  " . RED . "✗" . RESET . " $error\n";
    }
}

if (!empty($warnings)) {
    echo "\n" . YELLOW . BOLD . "Warnings (" . count($warnings) . "):" . RESET . "\n";
    foreach ($warnings as $warning) {
        echo "  " . YELLOW . "⚠" . RESET . " $warning\n";
    }
}

if (empty($errors) && $all_tables_exist) {
    echo "\n" . GREEN . BOLD . "✓ Migration completed successfully!" . RESET . "\n";
    echo "\nNext steps:\n";
    echo "  1. Verify database backup location\n";
    echo "  2. Set file permissions: chmod 600 config.php\n";
    echo "  3. Test login with admin / " . $admin_password . "\n";
    echo "  4. Review IMPLEMENTATION_GUIDE.md\n";
    echo "\n" . YELLOW . "⚠ Important: Change the admin password after first login!" . RESET . "\n";
} else {
    echo "\n" . RED . BOLD . "✗ Migration completed with issues. Please review above." . RESET . "\n";
    exit(1);
}

$conn->close();
echo "\n" . BOLD . "═══════════════════════════════════════════════════════════════" . RESET . "\n\n";
?>
