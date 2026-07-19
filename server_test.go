package securestorage

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type testTokens struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
}

func TestNormalWritesReturnValuesAndDoNotSetCookies(t *testing.T) {
	storage := New(WithSecure(false))
	userIDs := String(storage, "userId")
	tokens := JSON[testTokens](storage, "tokens")
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil)
	response := httptest.NewRecorder()

	userID := userIDs.Write(response, request, "1")
	storedTokens := tokens.Write(response, request, testTokens{
		AccessToken:  "access-token",
		RefreshToken: "refresh-token",
	})

	if userID == nil || *userID != "1" {
		t.Fatalf("expected original user id, got %#v", userID)
	}
	if storedTokens == nil || *storedTokens != `{"accessToken":"access-token","refreshToken":"refresh-token"}` {
		t.Fatalf("expected original tokens serialized as JSON, got %#v", storedTokens)
	}
	if got := response.Result().Cookies(); len(got) != 0 {
		t.Fatalf("expected no cookies, got %#v", got)
	}
}

func TestSecureWritesStoreCookiesAndReturnNil(t *testing.T) {
	storage := New(WithSecure(false))
	userIDs := String(storage, "userId")
	tokens := JSON[testTokens](storage, "tokens")
	request := secureRequest(http.MethodGet, "https://app.example.com/login")
	response := httptest.NewRecorder()

	userID := userIDs.Write(response, request, "1")
	storedTokens := tokens.Write(response, request, testTokens{
		AccessToken:  "access-token",
		RefreshToken: "refresh-token",
	})

	if userID != nil {
		t.Fatalf("expected nil user id, got %#v", userID)
	}
	if storedTokens != nil {
		t.Fatalf("expected nil tokens, got %#v", storedTokens)
	}

	cookies := response.Result().Cookies()
	userCookie := findCookie(cookies, "sessionstorage.userId")
	if userCookie == nil {
		t.Fatal("expected user id cookie")
	}
	if !userCookie.HttpOnly {
		t.Fatal("expected HttpOnly user id cookie")
	}

	readRequest := requestWithCookies(cookies)
	gotUserID, ok := userIDs.Read(httptest.NewRecorder(), readRequest)
	if !ok || gotUserID != "1" {
		t.Fatalf("expected user id from cookie, got %q ok=%v", gotUserID, ok)
	}
	gotTokens, ok := tokens.Read(httptest.NewRecorder(), readRequest)
	if !ok || gotTokens.AccessToken != "access-token" || gotTokens.RefreshToken != "refresh-token" {
		t.Fatalf("expected tokens from cookie, got %#v ok=%v", gotTokens, ok)
	}
}

func TestWriteMaxAgeIsUsedAsIsNotCappedByStorageMaxAge(t *testing.T) {
	storage := New(WithSecure(false), WithMaxAge(30))
	token := String(storage, "token")
	request := secureRequest(http.MethodGet, "https://app.example.com/write")
	response := httptest.NewRecorder()

	token.Write(response, request, "abc", WithWriteMaxAge(60))

	cookie := findCookie(response.Result().Cookies(), "sessionstorage.token")
	if cookie == nil {
		t.Fatal("expected token cookie")
	}
	if cookie.MaxAge != 60 {
		t.Fatalf("expected max age 60, got %d", cookie.MaxAge)
	}
}

func TestDefaultMaxAgeAppliesToCookies(t *testing.T) {
	cookieStorage := New(WithSecure(false))
	cookieToken := String(cookieStorage, "token")

	cookieResponse := httptest.NewRecorder()
	cookieToken.Write(cookieResponse, secureRequest(http.MethodGet, "https://app.example.com/cookie"), "abc")

	valueCookie := findCookie(cookieResponse.Result().Cookies(), "sessionstorage.token")
	if valueCookie == nil || valueCookie.MaxAge != defaultMaxAge {
		t.Fatalf("expected default value cookie max age, got %#v", valueCookie)
	}
}

func TestReadsUseHeadersBeforeStorage(t *testing.T) {
	storage := New(WithSecure(false))
	token := String(storage, "token", WithHeader("Authorization"))
	tokens := JSON[testTokens](storage, "tokens", WithHeaderFunc(BearerToken()))

	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/me", nil)
	request.Header.Set("Authorization", "Bearer abc")
	gotToken, ok := token.Read(httptest.NewRecorder(), request)
	if !ok || gotToken != "Bearer abc" {
		t.Fatalf("expected header token, got %q ok=%v", gotToken, ok)
	}

	request.Header.Set("Authorization", `Bearer {"accessToken":"a","refreshToken":"b"}`)
	gotTokens, ok := tokens.Read(httptest.NewRecorder(), request)
	if !ok || gotTokens.AccessToken != "a" || gotTokens.RefreshToken != "b" {
		t.Fatalf("expected header tokens, got %#v ok=%v", gotTokens, ok)
	}
}

func TestBearerTokenCanReadCustomHeaderName(t *testing.T) {
	storage := New(WithSecure(false))
	token := String(storage, "token", WithHeaderFunc(BearerToken("Ignored", "X-Token")))
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/me", nil)
	request.Header.Set("Ignored", "Bearer ignored")
	request.Header.Set("X-Token", "Bearer abc")

	gotToken, ok := token.Read(httptest.NewRecorder(), request)
	if !ok || gotToken != "abc" {
		t.Fatalf("expected custom bearer token, got %q ok=%v", gotToken, ok)
	}
}

func TestDeleteOnErrorClearsInvalidJSONCookie(t *testing.T) {
	storage := New(WithSecure(false), WithDeleteOnError(true))
	raw := String(storage, "user")
	user := JSON[struct {
		ID int `json:"id"`
	}](storage, "user")
	writeResponse := httptest.NewRecorder()

	raw.Write(writeResponse, secureRequest(http.MethodGet, "https://app.example.com/write"), "not-json")
	readResponse := httptest.NewRecorder()
	_, ok := user.Read(readResponse, requestWithCookies(writeResponse.Result().Cookies()))

	if ok {
		t.Fatal("expected invalid JSON read to fail")
	}
	deleted := findCookie(readResponse.Result().Cookies(), "sessionstorage.user")
	if deleted == nil || deleted.MaxAge != -1 {
		t.Fatalf("expected delete cookie, got %#v", deleted)
	}
}

func TestDeleteOnErrorDoesNotClearCookieForInvalidHeaderJSON(t *testing.T) {
	storage := New(WithSecure(false), WithDeleteOnError(true))
	raw := String(storage, "user")
	user := JSON[struct {
		ID int `json:"id"`
	}](storage, "user", WithHeader("X-User"))
	writeResponse := httptest.NewRecorder()

	raw.Write(writeResponse, secureRequest(http.MethodGet, "https://app.example.com/write"), `{"id":1}`)
	readRequest := requestWithCookies(writeResponse.Result().Cookies())
	readRequest.Header.Set("X-User", "not-json")
	readResponse := httptest.NewRecorder()
	_, ok := user.Read(readResponse, readRequest)

	if ok {
		t.Fatal("expected invalid header JSON read to fail")
	}
	if got := findCookie(readResponse.Result().Cookies(), "sessionstorage.user"); got != nil {
		t.Fatalf("expected cookie to survive an invalid header-sourced value, got %#v", got)
	}
}

func TestSignedCookiesStoreSignedValuesAndVerifyOnRead(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	token := SignedString(storage, "token")
	writeResponse := httptest.NewRecorder()

	result, err := token.Write(writeResponse, secureRequest(http.MethodGet, "https://app.example.com/write"), "abc")
	if err != nil {
		t.Fatalf("write signed cookie: %v", err)
	}
	if result != nil {
		t.Fatalf("expected nil securestorage result, got %#v", result)
	}

	cookie := findCookie(writeResponse.Result().Cookies(), "sessionstorage.token")
	if cookie == nil {
		t.Fatal("expected signed cookie")
	}
	if cookie.Value == "abc" || !strings.Contains(cookie.Value, ".") {
		t.Fatalf("expected signed cookie value, got %q", cookie.Value)
	}

	value, err := token.Read(httptest.NewRecorder(), requestWithCookies(writeResponse.Result().Cookies()))
	if err != nil {
		t.Fatalf("read signed cookie: %v", err)
	}
	if value != "abc" {
		t.Fatalf("expected verified value, got %q", value)
	}
}

func TestSignedWritesSignPassThroughValuesToo(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	token := SignedString(storage, "token")
	user := SignedJSON[struct {
		ID int `json:"id"`
	}](storage, "user")
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil)
	response := httptest.NewRecorder()

	signedToken, err := token.Write(response, request, "abc")
	if err != nil {
		t.Fatalf("write signed token: %v", err)
	}
	if signedToken == nil || *signedToken == "abc" || !strings.Contains(*signedToken, ".") {
		t.Fatalf("expected signed token, got %#v", signedToken)
	}
	if got := response.Result().Cookies(); len(got) != 0 {
		t.Fatalf("expected no cookies for a normal request, got %#v", got)
	}
	verifiedToken, err := storage.signer.verify(*signedToken)
	if err != nil || verifiedToken != "abc" {
		t.Fatalf("expected verifiable token, got %q err=%v", verifiedToken, err)
	}

	signedUser, err := user.Write(response, request, struct {
		ID int `json:"id"`
	}{ID: 1})
	if err != nil {
		t.Fatalf("write signed user: %v", err)
	}
	if signedUser == nil || *signedUser == `{"id":1}` || !strings.Contains(*signedUser, ".") {
		t.Fatalf("expected signed user json, got %#v", signedUser)
	}
	verifiedUser, err := storage.signer.verify(*signedUser)
	if err != nil || verifiedUser != `{"id":1}` {
		t.Fatalf("expected verifiable user json, got %q err=%v", verifiedUser, err)
	}
}

func TestSignedReadsVerifyHeaderValues(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	token := SignedString(storage, "token", WithHeader("Authorization"))
	user := SignedJSON[struct {
		ID int `json:"id"`
	}](storage, "user", WithHeader("Authorization"))

	signedToken, err := storage.signer.sign("abc")
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	signedUser, err := storage.signer.sign(`{"id":1}`)
	if err != nil {
		t.Fatalf("sign user: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/me", nil)
	request.Header.Set("Authorization", signedToken)
	gotToken, err := token.Read(httptest.NewRecorder(), request)
	if err != nil || gotToken != "abc" {
		t.Fatalf("expected verified header token, got %q err=%v", gotToken, err)
	}

	request.Header.Set("Authorization", signedUser)
	gotUser, err := user.Read(httptest.NewRecorder(), request)
	if err != nil || gotUser.ID != 1 {
		t.Fatalf("expected verified header user, got %#v err=%v", gotUser, err)
	}

	request.Header.Set("Authorization", "not-signed")
	_, err = token.Read(httptest.NewRecorder(), request)
	if err == nil {
		t.Fatalf("expected verification error for unsigned header token, err=%v", err)
	}
}

func TestSignedReadReturnsErrMissingWhenMissing(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	token := SignedString(storage, "token")
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/read", nil)

	_, err := token.Read(httptest.NewRecorder(), request)
	if !errors.Is(err, ErrMissing) {
		t.Fatalf("expected ErrMissing, got %v", err)
	}
}

func TestSignedCookiesRejectTamperedValues(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	token := SignedString(storage, "token")
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/read", nil)
	request.AddCookie(&http.Cookie{Name: "sessionstorage.token", Value: "tampered.tampered"})

	_, err := token.Read(httptest.NewRecorder(), request)
	if err == nil {
		t.Fatal("expected tampered signed cookie error")
	}
}

func TestSignedCookiesDeleteOnErrorForSignedJSON(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithDeleteOnError(true),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	user := SignedJSON[struct {
		ID int `json:"id"`
	}](storage, "user")
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/read", nil)
	request.AddCookie(&http.Cookie{Name: "sessionstorage.user", Value: "tampered.tampered"})
	response := httptest.NewRecorder()

	_, err := user.Read(response, request)
	if err == nil {
		t.Fatal("expected tampered signed cookie error")
	}
	deleted := findCookie(response.Result().Cookies(), "sessionstorage.user")
	if deleted == nil || deleted.MaxAge != -1 {
		t.Fatalf("expected delete cookie, got %#v", deleted)
	}
}

func TestSignedDeleteOnErrorDoesNotClearCookieForInvalidHeaderJSON(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithDeleteOnError(true),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	user := SignedJSON[struct {
		ID int `json:"id"`
	}](storage, "user", WithHeader("X-User"))

	signed, err := storage.signer.sign(`{"id":1}`)
	if err != nil {
		t.Fatalf("sign user: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/read", nil)
	request.AddCookie(&http.Cookie{Name: "sessionstorage.user", Value: url.QueryEscape(signed)})
	request.Header.Set("X-User", "not-signed")
	response := httptest.NewRecorder()

	_, err = user.Read(response, request)
	if err == nil {
		t.Fatal("expected invalid header value to fail verification")
	}
	if got := findCookie(response.Result().Cookies(), "sessionstorage.user"); got != nil {
		t.Fatalf("expected cookie to survive an invalid header-sourced value, got %#v", got)
	}
}

func TestSignedStringAndSignedJSONDeleteClearCookie(t *testing.T) {
	storage := New(
		WithSecure(false),
		WithSigner("top-secret-top-secret-top-secret"),
	)
	token := SignedString(storage, "token")
	user := SignedJSON[struct {
		ID int `json:"id"`
	}](storage, "user")

	tokenResponse := httptest.NewRecorder()
	token.Delete(tokenResponse)
	deletedToken := findCookie(tokenResponse.Result().Cookies(), "sessionstorage.token")
	if deletedToken == nil || deletedToken.MaxAge != -1 {
		t.Fatalf("expected delete cookie for token, got %#v", deletedToken)
	}

	userResponse := httptest.NewRecorder()
	user.Delete(userResponse)
	deletedUser := findCookie(userResponse.Result().Cookies(), "sessionstorage.user")
	if deletedUser == nil || deletedUser.MaxAge != -1 {
		t.Fatalf("expected delete cookie for user, got %#v", deletedUser)
	}
}

func TestSignedCookiesRejectShortSecret(t *testing.T) {
	defer func() {
		recovered := recover()
		if recovered == nil {
			t.Fatal("expected panic")
		}
		message, ok := recovered.(string)
		if !ok {
			t.Fatalf("expected string panic, got %#v", recovered)
		}
		want := "signed cookies secret must be at least 32 characters long."
		if message != want {
			t.Fatalf("expected %q, got %q", want, message)
		}
	}()

	New(WithSigner("short"))
}

func secureRequest(method string, target string) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	request.Header.Set(SecureStorageHeader, "true")
	return request
}

func requestWithCookies(cookies []*http.Cookie) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "https://app.example.com/read", nil)
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	return request
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}
