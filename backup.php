<?php
/**
 * Automated Database Backup Script
 * 
 * Setup cron job to run this script:
 * 0 2 * * * /usr/bin/php /path/to/backup.php
 * (Runs daily at 2 AM)
 * 
 * For Windows Task Scheduler:
 * php.exe C:\path\to\backup.php
 */

// Set error reporting
error_reporting(E_ALL);
ini_set('display_errors', 0);
ini_set('log_errors', 1);

// Configuration
define('BACKUP_DIR', dirname(__FILE__) . '/backups/');
define('RETENTION_DAYS', 30);
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_USER', getenv('DB_USER') ?: 'root');
define('DB_PASS', getenv('DB_PASS') ?: '');
define('DB_NAME', getenv('DB_NAME') ?: 'infosec_lab');

// Ensure backup directory exists
if (!is_dir(BACKUP_DIR)) {
    mkdir(BACKUP_DIR, 0700, true);
}

// Generate backup filename
$timestamp = date('Y-m-d_H-i-s');
$backup_file = BACKUP_DIR . "backup_" . $timestamp . ".sql";

// Perform mysqldump
$command = sprintf(
    'mysqldump --single-transaction --routines --triggers -h %s -u %s%s %s > %s',
    escapeshellarg(DB_HOST),
    escapeshellarg(DB_USER),
    DB_PASS ? ' -p' . escapeshellarg(DB_PASS) : '',
    escapeshellarg(DB_NAME),
    escapeshellarg($backup_file)
);

// Execute backup
$output = [];
$return_var = 0;
exec($command, $output, $return_var);

if ($return_var === 0 && file_exists($backup_file)) {
    $filesize = filesize($backup_file);
    $compressed_file = $backup_file . '.gz';
    
    // Compress backup with gzip
    system('gzip -9 ' . escapeshellarg($backup_file));
    
    if (file_exists($compressed_file)) {
        $compressed_size = filesize($compressed_file);
        error_log("✓ Backup successful: " . basename($compressed_file) . " (" . formatBytes($compressed_size) . ")");
        
        // Try to log to database
        try {
            $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
            if (!$conn->connect_error) {
                $stmt = $conn->prepare("INSERT INTO audit_log (action, table_name, new_values, timestamp) VALUES (?, ?, ?, NOW())");
                $action = "BACKUP";
                $table = "DATABASE";
                $values = json_encode([
                    "file" => basename($compressed_file),
                    "size" => $compressed_size,
                    "original_size" => $filesize,
                    "compression_ratio" => round(($filesize - $compressed_size) / $filesize * 100, 2) . "%"
                ]);
                $stmt->bind_param("sss", $action, $table, $values);
                $stmt->execute();
                $stmt->close();
                $conn->close();
            }
        } catch (Exception $e) {
            error_log("Could not log backup to database: " . $e->getMessage());
        }
    }
} else {
    error_log("✗ Backup failed!");
    error_log("Command: " . $command);
    if (!empty($output)) {
        error_log("Error: " . implode("\n", $output));
    }
    exit(1);
}

// Clean up old backups (retention policy)
$files = glob(BACKUP_DIR . "backup_*.sql.gz");
$now = time();
$deleted_count = 0;

foreach ($files as $file) {
    if (is_file($file)) {
        if ($now - filemtime($file) >= RETENTION_DAYS * 24 * 60 * 60) {
            unlink($file);
            $deleted_count++;
        }
    }
}

if ($deleted_count > 0) {
    error_log("Cleaned up " . $deleted_count . " old backup(s) (> " . RETENTION_DAYS . " days)");
}

// Helper function to format bytes
function formatBytes($bytes, $precision = 2) {
    $units = ['B', 'KB', 'MB', 'GB'];
    $bytes = max($bytes, 0);
    $pow = floor(($bytes ? log($bytes) : 0) / log(1024));
    $pow = min($pow, count($units) - 1);
    $bytes /= (1 << (10 * $pow));
    return round($bytes, $precision) . ' ' . $units[$pow];
}

// Return success
exit(0);
?>
