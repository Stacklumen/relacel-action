package fixtures

import (
	"html/template"
	"net/http"
	"os"
	"path/filepath"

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
		db.Raw("SELECT * FROM products WHERE name LIKE ?", "%"+c.Query("q")+"%").Scan(&products)
		db.Where("name = ?", c.Query("name")).Find(&products)
		c.JSON(http.StatusOK, products)
	})

	r.GET("/files/:name", func(c *gin.Context) {
		c.File(filepath.Join("/srv/uploads", filepath.Base(c.Param("name"))))
	})

	r.GET("/continue", func(c *gin.Context) {
		c.Redirect(http.StatusFound, "/account/"+c.Param("section"))
	})

	r.POST("/login", func(c *gin.Context) {
		c.SetCookie("auth_token", "value", 3600, "/", "example.com", true, true)
		c.Status(http.StatusNoContent)
	})
}

func bioHTML(bio string) template.HTML {
	return template.HTML("<p>Welcome</p>")
}

type Config struct {
	APIKey string
}

func defaultConfig() Config {
	return Config{APIKey: os.Getenv("API_KEY")}
}

func issue(userID string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": userID})
	return token.SignedString([]byte(os.Getenv("JWT_SIGNING_KEY")))
}
