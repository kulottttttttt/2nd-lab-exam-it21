<?php
/**
 * Input Validation Helper Class
 * Centralizes all input validation logic
 */

class Validator {
    
    /**
     * Validate email format
     */
    public static function validateEmail($email) {
        if (empty($email) || strlen($email) > 100) {
            return false;
        }
        return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
    }
    
    /**
     * Validate username (alphanumeric and underscore only)
     */
    public static function validateUsername($username) {
        if (empty($username) || strlen($username) < 3 || strlen($username) > 100) {
            return false;
        }
        return preg_match('/^[a-zA-Z0-9_]+$/', $username) === 1;
    }
    
    /**
     * Validate student ID
     */
    public static function validateStudentId($student_id) {
        if (empty($student_id) || strlen($student_id) > 50) {
            return false;
        }
        return true;
    }
    
    /**
     * Validate full name (letters, spaces, hyphens, apostrophes)
     */
    public static function validateName($name) {
        if (empty($name) || strlen($name) > 100) {
            return false;
        }
        return preg_match('/^[a-zA-Z\s\'-]+$/', $name) === 1;
    }
    
    /**
     * Validate password strength
     * Requirements: min 8 chars, uppercase, lowercase, digit, special char
     */
    public static function validatePassword($password) {
        if (strlen($password) < 8) {
            return false;
        }
        
        $has_upper = preg_match('/[A-Z]/', $password);
        $has_lower = preg_match('/[a-z]/', $password);
        $has_digit = preg_match('/[0-9]/', $password);
        $has_special = preg_match('/[!@#$%^&*()_+\-=\[\]{};:\'",.<>?\/]/', $password);
        
        return $has_upper && $has_lower && $has_digit && $has_special;
    }
    
    /**
     * Validate integer
     */
    public static function validateInteger($value) {
        return filter_var($value, FILTER_VALIDATE_INT) !== false;
    }
    
    /**
     * Sanitize string input
     */
    public static function sanitizeString($string, $max_length = 255) {
        if (is_null($string)) {
            return null;
        }
        
        $string = trim($string);
        if (strlen($string) > $max_length) {
            $string = substr($string, 0, $max_length);
        }
        
        return $string;
    }
    
    /**
     * Sanitize integer
     */
    public static function sanitizeInteger($value) {
        return intval($value);
    }
}
?>
