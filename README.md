# go-securestorage

`go-securestorage` moves selected values out of JSON API responses for browser
clients using `web-securestorage`, while keeping normal API responses unchanged.
Handlers call `Write` when returning sensitive values and `Read` when they need
them later.

Opted-in browser clients get `null` in the JSON response. Normal clients get
the original value.

## Install

```sh
go get github.com/eriicafes/go-securestorage
```

```go
import "github.com/eriicafes/go-securestorage"
```

## Usage

Create a `SecureStorage` value, then define the values your handlers read
and write.

```go
package main

import (
	"encoding/json"
	"net/http"

	"github.com/eriicafes/go-securestorage"
)

var storage = securestorage.New()
var accessTokens = securestorage.String(storage, "accessToken")
var refreshTokens = securestorage.String(storage, "refreshToken")

func login(w http.ResponseWriter, r *http.Request) {
	session := loginUser(r)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accessToken": accessTokens.Write(w, r, session.AccessToken),
		"refreshToken": refreshTokens.Write(w, r, session.RefreshToken),
		"user":         session.User,
	})
}

func me(w http.ResponseWriter, r *http.Request) {
	accessToken, _ := accessTokens.Read(w, r)
	user := authenticate(accessToken)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user": user,
	})
}
```

Without the securestorage header, `Write` returns the original value (`JSON`
returns the serialized value). With the header, `Write` stores the value in
cookies and returns `nil`.

## Reading from headers

Reads can check a request header before reading stored values.

```go
token := securestorage.String(storage, "token",
	securestorage.WithHeader("X-API-Token"),
)

value, ok := token.Read(w, r)
```

For other parsing, use `WithHeaderFunc`.

Use `BearerToken()` with `WithHeaderFunc` to read and strip a bearer token from
the `Authorization` header.

```go
token := securestorage.String(storage, "token",
	securestorage.WithHeaderFunc(securestorage.BearerToken()),
)
```

Pass a header name to read from a different header.

```go
token := securestorage.String(storage, "token",
	securestorage.WithHeaderFunc(securestorage.BearerToken("X-Access-Token")),
)
```

An empty header value is treated the
same as a missing one, and the lookup falls through to stored values.

## Client usage

Install and use the `web-securestorage` npm package in browser clients.

```sh
npm install web-securestorage
```

```ts
import { secureStorage } from "web-securestorage";

const response = await secureStorage.fetch("/login", {
  method: "POST",
  body: JSON.stringify({ email, password }),
});

await response.json();
// { accessToken: null, refreshToken: null, user: { ... } }
```

For cross-origin requests, configure CORS on the server to allow credentials
and the calling origin.

## Deleting values

`Delete` removes the stored cookie for a key if it is present.

```go
userIDs.Delete(w)
```

## Signing values

Use `WithSigner` to sign values. Values returned to requests that do not opt in
are signed too.

```go
storage := securestorage.New(
	securestorage.WithSigner(os.Getenv("SECURE_STORAGE_SECRET")),
)

type claims struct {
	UserID string `json:"userId"`
	Role   string `json:"role"`
}

signedClaims := securestorage.SignedJSON[claims](storage, "claims")
signedClaims.Write(w, r, claims{
	UserID: "user_123",
	Role:   "admin",
})

storedClaims, err := signedClaims.Read(w, r)
```

## Options

- `WithSigner(secret)`: sign values with `secret` (at least 32 characters) for
  `SignedString`/`SignedJSON`.
- `WithPath(path)`: cookie path. Default: `"/"`.
- `WithSecure(secure)`: set the cookie `Secure` flag. Default: `true`.
- `WithSameSite(sameSite)`: cookie SameSite mode. Default:
  `http.SameSiteLaxMode`.
- `WithMaxAge(maxAge)`: default write Max-Age in seconds. Default: one year.
- `WithDeleteOnError(deleteOnError)`: deletes an invalid value after a failed
  read.
- `WithWriteMaxAge(maxAge)`: set the max age for one write. Defaults to
  `WithMaxAge`.
- `WithReadDeleteOnError(deleteOnError)`: overrides `WithDeleteOnError` for a
  read.
- `WithHeader(name)` / `WithHeaderFunc(read)`: read a request header before
  falling back to stored values, for `String`/`JSON`/`SignedString`/
  `SignedJSON`.

`WithDeleteOnError` only clears an invalid stored value. A bad value supplied
through `WithHeader`/`WithHeaderFunc` does not delete the stored value.

## License

MIT
