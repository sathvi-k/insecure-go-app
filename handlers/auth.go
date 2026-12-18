package handlers

import (
	"crypto/pbkdf2"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

// VULNERABILITY: Using weak hashing algorithms
func HashPassword(password string) string {
	salt := make([]byte, 16)
	if _, err := crand.Read(salt); err != nil {
		panic(err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(key)
}

func HashPasswordSHA1(password string) string {
	return HashPassword(password)
}

// VULNERABILITY: Insecure random token generation
func GenerateSessionToken() string {
	// Using math/rand instead of crypto/rand - predictable
	rand.Seed(time.Now().UnixNano())
	token := make([]byte, 32)
	for i := range token {
		token[i] = byte(rand.Intn(256))
	}
	return hex.EncodeToString(token)
}

// VULNERABILITY: Timing attack vulnerable comparison
func ValidateToken(provided, expected string) bool {
	// Direct string comparison is vulnerable to timing attacks
	return provided == expected
}

// VULNERABILITY: No CSRF protection
func UpdateProfileHandler(w http.ResponseWriter, r *http.Request) {
	// No CSRF token validation
	email := r.FormValue("email")
	name := r.FormValue("name")

	// Process update without CSRF check
	fmt.Fprintf(w, "Profile updated: %s, %s", name, email)
}

// VULNERABILITY: Insecure cookie settings
func SetAuthCookie(w http.ResponseWriter, token string) {
	cookie := &http.Cookie{
		Name:     "auth_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}

// VULNERABILITY: Information leakage in error messages
func AuthenticateUser(username, password string) (bool, error) {
	// Detailed error messages help attackers
	if username == "" {
		return false, fmt.Errorf("username '%s' not found in database", username)
	}
	if password == "" {
		return false, fmt.Errorf("incorrect password for user '%s'", username)
	}
	return true, nil
}
