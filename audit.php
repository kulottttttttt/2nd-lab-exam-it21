<?php
/**
 * Audit Logging Helper Functions
 * Used for compliance and forensic analysis
 */

/**
 * Log audit action to database
 */
function logAuditAction($conn, $action, $table, $record_id, $user_id, $old_values = null, $new_values = null) {
    $stmt = $conn->prepare("INSERT INTO audit_log 
                           (action, table_name, record_id, user_id, old_values, new_values, ip_address, timestamp) 
                           VALUES (?, ?, ?, ?, ?, ?, ?, NOW())");
    
    if (!$stmt) {
        error_log("Audit logging error: " . $conn->error);
        return false;
    }
    
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'UNKNOWN';
    $old_json = $old_values ? json_encode($old_values) : null;
    $new_json = $new_values ? json_encode($new_values) : null;
    
    $stmt->bind_param("ssiisss", $action, $table, $record_id, $user_id, $old_json, $new_json, $ip);
    $result = $stmt->execute();
    $stmt->close();
    
    return $result;
}

/**
 * Log login attempt
 */
function logLoginAttempt($conn, $username, $success) {
    $stmt = $conn->prepare("INSERT INTO audit_log 
                           (action, table_name, new_values, ip_address, timestamp) 
                           VALUES (?, ?, ?, ?, NOW())");
    
    if (!$stmt) {
        error_log("Login logging error: " . $conn->error);
        return false;
    }
    
    $action = $success ? "LOGIN_SUCCESS" : "LOGIN_FAILED";
    $table = "users";
    $values = json_encode(["username" => $username, "ip" => $_SERVER['REMOTE_ADDR']]);
    $ip = $_SERVER['REMOTE_ADDR'];
    
    $stmt->bind_param("ssss", $action, $table, $values, $ip);
    $result = $stmt->execute();
    $stmt->close();
    
    return $result;
}

/**
 * Log deletion
 */
function logDeletion($conn, $table, $record_id, $user_id, $record_data) {
    return logAuditAction($conn, "DELETE", $table, $record_id, $user_id, $record_data, null);
}

/**
 * Log creation
 */
function logCreation($conn, $table, $record_id, $user_id, $record_data) {
    return logAuditAction($conn, "INSERT", $table, $record_id, $user_id, null, $record_data);
}

/**
 * Log update
 */
function logUpdate($conn, $table, $record_id, $user_id, $old_data, $new_data) {
    return logAuditAction($conn, "UPDATE", $table, $record_id, $user_id, $old_data, $new_data);
}
?>
