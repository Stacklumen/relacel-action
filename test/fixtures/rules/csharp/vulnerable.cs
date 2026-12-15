using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Dapper;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Microsoft.EntityFrameworkCore;
using MongoDB.Bson;
using Newtonsoft.Json;

namespace Fixtures.Vulnerable
{
    public class AccountController : Controller
    {
        // ruleid: relacel.csharp.hardcoded-credentials.assigned-secret
        private const string DbPassword = "hunter2-production";

        // ruleid: relacel.csharp.hardcoded-credentials.literal-key-material
        private const string ConnectionString = "Server=db.internal;Database=Shop;User Id=shop;Password=Sup3rS3cret;";

        private readonly SqlConnection _connection = new SqlConnection(Environment.GetEnvironmentVariable("SHOP_DB"));
        private readonly ShopContext _db;
        private readonly HttpClient _httpClient = new HttpClient();

        public AccountController(ShopContext db)
        {
            _db = db;
        }

        public IActionResult Search(string q)
        {
            // ruleid: relacel.csharp.sql-injection.built-query
            var command = new SqlCommand("SELECT * FROM Users WHERE Name = '" + q + "'", _connection);
            command.ExecuteReader();
            return View();
        }

        public IActionResult Orders([FromQuery] string status)
        {
            // ruleid: relacel.csharp.sql-injection.built-query
            var orders = _db.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE Status = '{status}'").ToList();
            // ruleid: relacel.csharp.sql-injection.built-query
            var count = _connection.ExecuteScalar<int>("SELECT COUNT(*) FROM Orders WHERE Status = '" + status + "'");
            return Json(new { orders, count });
        }

        public IActionResult Ping(string host)
        {
            // ruleid: relacel.csharp.command-injection.shell-command
            Process.Start("cmd.exe", "/c ping -n 1 " + host);
            return Ok();
        }

        public IActionResult RunTool([FromQuery] string tool)
        {
            // ruleid: relacel.csharp.command-injection.request-program
            Process.Start(tool, "--version");
            return Ok();
        }

        public IActionResult Member(string uid)
        {
            var entry = new DirectoryEntry("LDAP://dc=example,dc=com");
            // ruleid: relacel.csharp.ldap-injection.built-filter
            var searcher = new DirectorySearcher(entry, "(&(objectClass=user)(sAMAccountName=" + uid + "))");
            return Json(searcher.FindOne() != null);
        }

        public IActionResult Role(string user)
        {
            var doc = new XmlDocument();
            doc.Load("users.xml");
            // ruleid: relacel.csharp.xpath-injection.built-expression
            var node = doc.SelectSingleNode($"//user[@name='{user}']/role");
            return Content(node?.InnerText ?? "none");
        }

        public IActionResult Hello(string name)
        {
            // ruleid: relacel.csharp.xss.response-from-request
            return Content($"<h1>Hello {name}</h1>", "text/html");
        }

        public IHtmlContent Bio(UserProfile profile)
        {
            // ruleid: relacel.csharp.xss.raw-html
            return new HtmlString("<p>" + profile.Bio + "</p>");
        }

        public IActionResult Download(string file)
        {
            // ruleid: relacel.csharp.path-traversal.request-file-path
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/files", file));
            return File(bytes, "application/octet-stream");
        }

        public async System.Threading.Tasks.Task<IActionResult> Preview(string url)
        {
            // ruleid: relacel.csharp.ssrf.request-url
            var body = await _httpClient.GetStringAsync(url);
            return Json(new { length = body.Length });
        }

        public object Restore(Stream body)
        {
            // ruleid: relacel.csharp.deserialization.binary-formatter
            var formatter = new BinaryFormatter();
            return formatter.Deserialize(body);
        }

        public object Import(string json)
        {
            // ruleid: relacel.csharp.deserialization.type-name-handling
            var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
            return JsonConvert.DeserializeObject(json, settings);
        }

        public byte[] Seal(byte[] key, byte[] data)
        {
            // ruleid: relacel.csharp.weak-crypto.broken-cipher
            using var des = DES.Create();
            using var aes = Aes.Create();
            // ruleid: relacel.csharp.weak-crypto.broken-cipher
            aes.Mode = CipherMode.ECB;
            aes.Key = key;
            return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
        }

        public byte[] PasswordDigest(string password)
        {
            // ruleid: relacel.csharp.weak-hash.md5-sha1
            using var md5 = MD5.Create();
            return md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        }

        public string NewResetToken()
        {
            var random = new Random();
            // ruleid: relacel.csharp.insecure-randomness.system-random-secret
            var resetToken = random.Next(100000, 999999).ToString();
            return resetToken;
        }

        public IActionResult Login(string returnUrl)
        {
            // ruleid: relacel.csharp.insecure-cookie.flags-missing
            Response.Cookies.Append("session_id", Guid.NewGuid().ToString(), new CookieOptions { HttpOnly = true });
            // ruleid: relacel.csharp.open-redirect.redirect-to-request
            return Redirect(returnUrl);
        }

        public XmlDocument Parse(Stream xml)
        {
            // ruleid: relacel.csharp.xxe.dtd-processing
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
            var doc = new XmlDocument();
            doc.Load(XmlReader.Create(xml, settings));
            return doc;
        }

        public async System.Threading.Tasks.Task<object> Calculate(string formula)
        {
            // ruleid: relacel.csharp.code-injection.dynamic-code
            return await CSharpScript.EvaluateAsync("var total = " + formula + "; return total;");
        }

        public object FindByName(MongoDB.Driver.IMongoCollection<BsonDocument> users, string name)
        {
            // ruleid: relacel.csharp.nosql-injection.mongo-built-query
            var filter = new BsonDocument("$where", "this.name == '" + name + "'");
            return users.Find(filter).FirstOrDefault();
        }
    }
}
