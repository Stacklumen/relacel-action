package fixtures

import (
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"
)

type Product struct {
	ID   uint
	Name string
}

func registerRoutes(r *gin.Engine, db *gorm.DB) {
	r.GET("/products", func(c *gin.Context) {
		var products []Product
		// ruleid: relacel.go.sql-injection.built-query
		db.Raw("SELECT * FROM products WHERE name LIKE '%" + c.Query("q") + "%'").Scan(&products)
		c.JSON(http.StatusOK, products)
	})

	r.GET("/files/:name", func(c *gin.Context) {
		// ruleid: relacel.go.path-traversal.request-file-path
		c.File("/srv/uploads/" + c.Param("name"))
	})

	r.GET("/continue", func(c *gin.Context) {
		// ruleid: relacel.go.open-redirect.redirect-to-request
		c.Redirect(http.StatusFound, c.DefaultQuery("return_to", "/"))
	})

	r.POST("/login", func(c *gin.Context) {
		// ruleid: relacel.go.insecure-cookie.flags-missing
		c.SetCookie("auth_token", "value", 3600, "/", "example.com", false, true)
		c.Status(http.StatusNoContent)
	})
}

func bioHTML(bio string) template.HTML {
	// ruleid: relacel.go.xss.unescaped-template-value
	return template.HTML("<p>" + bio + "</p>")
}

type Config struct {
	APIKey string
}

func defaultConfig() Config {
	// ruleid: relacel.go.hardcoded-credentials.assigned-secret
	return Config{APIKey: "a8f5f167f44f4964e6c998dee827110c"}
}

func issue(userID string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": userID})
	// ruleid: relacel.go.hardcoded-credentials.assigned-secret
	return token.SignedString([]byte("my-super-secret-signing-key"))
}
