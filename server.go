package securestorage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// SecureStorageHeader is sent by from a securestorage client.
const SecureStorageHeader = "X-Web-SecureStorage"

const defaultMaxAge = 60 * 60 * 24 * 365 // 365 days
const minSigningKeyLength = 32

// ErrMissing indicates that the value was missing for the key.
var ErrMissing = errors.New("securestorage: no value")

// IsSecureStorageRequest reports whether a request opted in to securestorage.
func IsSecureStorageRequest(r *http.Request) bool {
	return r.Header.Get(SecureStorageHeader) == "true"
}

type option func(*SecureStorage)

type writeOption func(*writeOptions)

type readOption func(*readOptions)

type writeOptions struct {
	maxAge int
}

type readOptions struct {
	deleteOnError *bool
}

// SecureStorage stores values as HttpOnly cookies when a request
// opts in to securestorage.
type SecureStorage struct {
	signer        *signer
	prefix        string
	path          string
	secure        bool
	sameSite      http.SameSite
	maxAge        int
	deleteOnError bool
}

// New creates a SecureStorage instance.
func New(options ...option) SecureStorage {
	server := SecureStorage{
		prefix:   "sessionstorage.",
		path:     "/",
		secure:   true,
		sameSite: http.SameSiteLaxMode,
		maxAge:   defaultMaxAge,
	}
	for _, opt := range options {
		opt(&server)
	}
	return server
}

// WithSigner configures a signer that signs values with secret using
// HMAC-SHA256.
func WithSigner(secret string) option {
	return func(server *SecureStorage) {
		server.signer = newSigner(secret)
	}
}

// WithPrefix configures the cookie name prefix.
func WithPrefix(prefix string) option {
	return func(server *SecureStorage) {
		server.prefix = prefix
	}
}

// WithPath configures the cookie path.
func WithPath(path string) option {
	return func(server *SecureStorage) {
		server.path = path
	}
}

// WithSecure configures whether cookies require HTTPS.
func WithSecure(secure bool) option {
	return func(server *SecureStorage) {
		server.secure = secure
	}
}

// WithSameSite configures the SameSite value used by cookies.
func WithSameSite(sameSite http.SameSite) option {
	return func(server *SecureStorage) {
		server.sameSite = sameSite
	}
}

// WithMaxAge configures the default cookie Max-Age for writes, in seconds.
func WithMaxAge(maxAge int) option {
	return func(server *SecureStorage) {
		server.maxAge = maxAge
	}
}

// WithDeleteOnError deletes an invalid value after a failed read.
func WithDeleteOnError(deleteOnError bool) option {
	return func(server *SecureStorage) {
		server.deleteOnError = deleteOnError
	}
}

// WithWriteMaxAge configures the write's cookie Max-Age. Defaults to
// WithMaxAge.
func WithWriteMaxAge(maxAge int) writeOption {
	return func(options *writeOptions) {
		options.maxAge = maxAge
	}
}

// WithReadDeleteOnError overrides WithDeleteOnError for a read.
func WithReadDeleteOnError(deleteOnError bool) readOption {
	return func(options *readOptions) {
		options.deleteOnError = &deleteOnError
	}
}

func (s SecureStorage) write(
	w http.ResponseWriter,
	r *http.Request,
	key string,
	value string,
	options ...writeOption,
) (*string, error) {
	if !IsSecureStorageRequest(r) {
		return &value, nil
	}

	writeOptions := writeOptions{maxAge: s.maxAge}
	for _, opt := range options {
		opt(&writeOptions)
	}

	cookie := &http.Cookie{
		Name:     s.prefix + url.PathEscape(key),
		Value:    url.QueryEscape(value),
		Path:     s.path,
		MaxAge:   writeOptions.maxAge,
		Secure:   s.secure,
		HttpOnly: true,
		SameSite: s.sameSite,
	}
	http.SetCookie(w, cookie)
	return nil, nil
}

func (s SecureStorage) writeSigned(
	w http.ResponseWriter,
	r *http.Request,
	key string,
	value string,
	options ...writeOption,
) (*string, error) {
	signed, err := s.signer.sign(value)
	if err != nil {
		return nil, err
	}
	return s.write(w, r, key, signed, options...)
}

// read gets value from the request header or cookie. The boolean reports
// whether the value was present.
func (s SecureStorage) read(
	w http.ResponseWriter,
	r *http.Request,
	key string,
	storage storageOptions,
	options ...readOption,
) (string, bool) {
	if storage.headerFunc != nil {
		if value := storage.headerFunc(r); value != "" {
			return value, true
		}
	}
	value, err := s.readCookie(w, r, key, options...)
	if err != nil {
		return "", false
	}
	return value, true
}

// readSigned gets and verifies a signed value from the request header or
// cookie. It returns ErrMissing if value was missing, or an error if
// verification fails.
func (s SecureStorage) readSigned(
	w http.ResponseWriter,
	r *http.Request,
	key string,
	storage storageOptions,
	options ...readOption,
) (string, error) {
	if storage.headerFunc != nil {
		if value := storage.headerFunc(r); value != "" {
			return s.signer.verify(value)
		}
	}

	raw, err := s.readCookie(w, r, key, options...)
	if err != nil {
		return "", err
	}
	value, err := s.signer.verify(raw)
	if err != nil {
		if s.shouldDeleteOnError(options...) {
			s.delete(w, key)
		}
		return "", err
	}
	return value, nil
}

// readCookie gets value from the cookie only, deleting it if the value can't
// be decoded and delete-on-error applies.
func (s SecureStorage) readCookie(
	w http.ResponseWriter,
	r *http.Request,
	key string,
	options ...readOption,
) (string, error) {
	cookie, err := r.Cookie(s.prefix + url.PathEscape(key))
	if err != nil {
		return "", ErrMissing
	}
	value, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		if s.shouldDeleteOnError(options...) {
			s.delete(w, key)
		}
		return "", err
	}
	return value, nil
}

func (s SecureStorage) delete(w http.ResponseWriter, key string) {
	cookie := &http.Cookie{
		Name:     s.prefix + url.PathEscape(key),
		Value:    "",
		Path:     s.path,
		MaxAge:   -1,
		Secure:   s.secure,
		HttpOnly: true,
		SameSite: s.sameSite,
	}
	http.SetCookie(w, cookie)
}

func (s SecureStorage) shouldDeleteOnError(options ...readOption) bool {
	readOptions := readOptions{}
	for _, opt := range options {
		opt(&readOptions)
	}
	if readOptions.deleteOnError != nil {
		return *readOptions.deleteOnError
	}
	return s.deleteOnError
}

type signer struct {
	secret []byte
}

// newSigner returns a signer that signs values with secret using HMAC-SHA256.
func newSigner(secret string) *signer {
	if len(secret) < minSigningKeyLength {
		panic(fmt.Sprintf("signed cookies secret must be at least %d characters long.", minSigningKeyLength))
	}
	return &signer{secret: []byte(secret)}
}

func (s *signer) sign(value string) (string, error) {
	encodedValue := base64.RawURLEncoding.EncodeToString([]byte(value))
	mac := hmac.New(sha256.New, s.secret)
	if _, err := mac.Write([]byte(encodedValue)); err != nil {
		return "", err
	}
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encodedValue + "." + signature, nil
}

func (s *signer) verify(value string) (string, error) {
	parts := strings.SplitN(value, ".", 2)
	if len(parts) != 2 {
		return "", errors.New("securestorage: invalid signed cookie value")
	}
	encodedValue, encodedSignature := parts[0], parts[1]
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil {
		return "", err
	}

	mac := hmac.New(sha256.New, s.secret)
	if _, err := mac.Write([]byte(encodedValue)); err != nil {
		return "", err
	}
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return "", errors.New("securestorage: invalid signed cookie value")
	}
	unsigned, err := base64.RawURLEncoding.DecodeString(encodedValue)
	if err != nil {
		return "", err
	}
	return string(unsigned), nil
}

type storageOption func(*storageOptions)

type storageOptions struct {
	headerFunc func(*http.Request) string
}

// WithHeader configures storage reads to use a request header before reading
// cookie storage.
func WithHeader(name string) storageOption {
	return func(options *storageOptions) {
		options.headerFunc = func(r *http.Request) string {
			return r.Header.Get(name)
		}
	}
}

// WithHeaderFunc configures storage reads to use a custom request header parser
// before reading cookie storage.
func WithHeaderFunc(read func(*http.Request) string) storageOption {
	return func(options *storageOptions) {
		options.headerFunc = read
	}
}

// BearerToken reads a bearer token from a request header. Default:
// Authorization. When multiple names are provided, the last one is used.
func BearerToken(name ...string) func(*http.Request) string {
	headerName := "Authorization"
	if len(name) > 0 {
		headerName = name[len(name)-1]
	}

	return func(r *http.Request) string {
		value := r.Header.Get(headerName)
		if !strings.HasPrefix(value, "Bearer ") {
			return ""
		}
		return strings.TrimPrefix(value, "Bearer ")
	}
}

// fromHeader reports whether a read for r would be satisfied by the header,
// bypassing cookie storage entirely.
func (o storageOptions) fromHeader(r *http.Request) bool {
	return o.headerFunc != nil && o.headerFunc(r) != ""
}

// Unsigned values.

// Value stores and retrieves a value of type T for a key.
type Value[T any] interface {
	// Write sets value in an HttpOnly cookie and returns nil if the request
	// opts in to securestorage, otherwise it returns value.
	Write(w http.ResponseWriter, r *http.Request, value T, options ...writeOption) *string
	// Read gets value from the request cookie or headers. The boolean
	// reports whether the value was present.
	Read(w http.ResponseWriter, r *http.Request, options ...readOption) (T, bool)
	// Delete removes value.
	Delete(w http.ResponseWriter)
}

type stringStorage struct {
	storage SecureStorage
	key     string
	options storageOptions
}

// String creates string storage for key.
func String(
	server SecureStorage,
	key string,
	options ...storageOption,
) Value[string] {
	storageOptions := storageOptions{}
	for _, opt := range options {
		opt(&storageOptions)
	}

	return stringStorage{
		storage: server,
		key:     key,
		options: storageOptions,
	}
}

func (s stringStorage) Write(
	w http.ResponseWriter,
	r *http.Request,
	value string,
	options ...writeOption,
) *string {
	result, err := s.storage.write(w, r, s.key, value, options...)
	if err != nil {
		return nil
	}
	return result
}

func (s stringStorage) Read(w http.ResponseWriter, r *http.Request, options ...readOption) (string, bool) {
	return s.storage.read(w, r, s.key, s.options, options...)
}

func (s stringStorage) Delete(w http.ResponseWriter) {
	s.storage.delete(w, s.key)
}

type jsonStorage[T any] struct {
	storage SecureStorage
	key     string
	options storageOptions
}

// JSON creates JSON storage for key.
func JSON[T any](
	server SecureStorage,
	key string,
	options ...storageOption,
) Value[T] {
	storageOptions := storageOptions{}
	for _, opt := range options {
		opt(&storageOptions)
	}

	return jsonStorage[T]{
		storage: server,
		key:     key,
		options: storageOptions,
	}
}

func (s jsonStorage[T]) Write(
	w http.ResponseWriter,
	r *http.Request,
	value T,
	options ...writeOption,
) *string {
	serialized, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	result, err := s.storage.write(w, r, s.key, string(serialized), options...)
	if err != nil {
		return nil
	}
	return result
}

func (s jsonStorage[T]) Read(w http.ResponseWriter, r *http.Request, options ...readOption) (T, bool) {
	var zero T
	value, ok := s.storage.read(w, r, s.key, s.options, options...)
	if !ok {
		return zero, false
	}

	var result T
	if err := json.Unmarshal([]byte(value), &result); err != nil {
		if !s.options.fromHeader(r) && s.storage.shouldDeleteOnError(options...) {
			s.storage.delete(w, s.key)
		}
		return zero, false
	}
	return result, true
}

func (s jsonStorage[T]) Delete(w http.ResponseWriter) {
	s.storage.delete(w, s.key)
}

// Signed values.

// SignedValue stores and retrieves a signed value of type T for a key.
type SignedValue[T any] interface {
	// Write signs value, then sets it in an HttpOnly cookie and returns nil
	// if the request opts in to securestorage, otherwise it returns the
	// signed value. It returns signing errors.
	Write(w http.ResponseWriter, r *http.Request, value T, options ...writeOption) (*string, error)
	// Read gets and verifies a signed value from the request cookie or
	// headers. It returns ErrMissing if value was missing, or an error if
	// verification fails.
	Read(w http.ResponseWriter, r *http.Request, options ...readOption) (T, error)
	// Delete removes value.
	Delete(w http.ResponseWriter)
}

type signedStringStorage struct {
	storage SecureStorage
	key     string
	options storageOptions
}

// SignedString creates signed string storage for key.
// WithSigner is required.
func SignedString(
	server SecureStorage,
	key string,
	options ...storageOption,
) SignedValue[string] {
	if server.signer == nil {
		panic("securestorage: missing signer")
	}

	storageOptions := storageOptions{}
	for _, opt := range options {
		opt(&storageOptions)
	}

	return signedStringStorage{
		storage: server,
		key:     key,
		options: storageOptions,
	}
}

func (s signedStringStorage) Write(
	w http.ResponseWriter,
	r *http.Request,
	value string,
	options ...writeOption,
) (*string, error) {
	return s.storage.writeSigned(w, r, s.key, value, options...)
}

func (s signedStringStorage) Read(w http.ResponseWriter, r *http.Request, options ...readOption) (string, error) {
	return s.storage.readSigned(w, r, s.key, s.options, options...)
}

func (s signedStringStorage) Delete(w http.ResponseWriter) {
	s.storage.delete(w, s.key)
}

type signedJSONStorage[T any] struct {
	storage SecureStorage
	key     string
	options storageOptions
}

// SignedJSON creates signed JSON storage for key.
// WithSigner is required.
func SignedJSON[T any](
	server SecureStorage,
	key string,
	options ...storageOption,
) SignedValue[T] {
	if server.signer == nil {
		panic("securestorage: missing signer")
	}

	storageOptions := storageOptions{}
	for _, opt := range options {
		opt(&storageOptions)
	}

	return signedJSONStorage[T]{
		storage: server,
		key:     key,
		options: storageOptions,
	}
}

func (s signedJSONStorage[T]) Write(
	w http.ResponseWriter,
	r *http.Request,
	value T,
	options ...writeOption,
) (*string, error) {
	serialized, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return s.storage.writeSigned(w, r, s.key, string(serialized), options...)
}

func (s signedJSONStorage[T]) Read(w http.ResponseWriter, r *http.Request, options ...readOption) (T, error) {
	var zero T
	value, err := s.storage.readSigned(w, r, s.key, s.options, options...)
	if err != nil {
		return zero, err
	}

	var result T
	if err := json.Unmarshal([]byte(value), &result); err != nil {
		if !s.options.fromHeader(r) && s.storage.shouldDeleteOnError(options...) {
			s.storage.delete(w, s.key)
		}
		return zero, err
	}
	return result, nil
}

func (s signedJSONStorage[T]) Delete(w http.ResponseWriter) {
	s.storage.delete(w, s.key)
}
