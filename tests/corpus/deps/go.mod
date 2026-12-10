module example.com/app

go 1.22 // QSCS-EXPECT[DEP003]

require (
	golang.org/x/crypto v0.21.0 // QSCS-EXPECT[DEP001]
	github.com/cloudflare/circl v1.3.7 // QSCS-EXPECT[DEP001]
	github.com/stretchr/testify v1.9.0
)
