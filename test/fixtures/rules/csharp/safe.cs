using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Xml;
using Dapper;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using MongoDB.Driver;
using Newtonsoft.Json;

namespace Fixtures.Safe
{
    public class AccountController : Controller
    {
        private static readonly string DbPassword = Environment.GetEnvironmentVariable("DB_PASSWORD");
        private const string PasswordField = "password";
        private const string PlaceholderPassword = "changeme";
        private const string ConnectionTemplate = "Server=db.internal;Database=Shop;User Id=shop;Password={0};";
        private static readonly HashSet<string> AllowedHosts = new() { "api.example.com" };

        private readonly SqlConnection _connection = new SqlConnection(Environment.GetEnvironmentVariable("SHOP_DB"));
        private readonly ShopContext _db;
        private readonly HttpClient _httpClient = new HttpClient();
        private readonly IUserRepository _users;

        public AccountController(ShopContext db, IUserRepository users)
        {
            _db = db;
            _users = users;
        }

        public IActionResult Search(string q)
        {
            var command = new SqlCommand("SELECT * FROM Users WHERE Name = @name", _connection);
            command.Parameters.AddWithValue("@name", q);
            command.ExecuteReader();
            return View();
        }

        public IActionResult Orders([FromQuery] string status)
        {
            var orders = _db.Orders.FromSql($"SELECT * FROM Orders WHERE Status = {status}").ToList();
            var count = _connection.ExecuteScalar<int>("SELECT COUNT(*) FROM Orders WHERE Status = @status", new { status });
            return Json(new { orders, count });
        }

        public IActionResult Ping(string host)
        {
            var info = new ProcessStartInfo("ping");
            info.ArgumentList.Add("-n");
            info.ArgumentList.Add("1");
            info.ArgumentList.Add(host);
            Process.Start(info);
            Process.Start("cmd.exe", "/c ver");
            return Ok();
        }

        public IActionResult Member(string uid)
        {
            var entry = new DirectoryEntry("LDAP://dc=example,dc=com");
            var searcher = new DirectorySearcher(entry, "(&(objectClass=user)(sAMAccountName=" + LdapFilterEncode(uid) + "))");
            return Json(searcher.FindOne() != null);
        }

        public IActionResult Role(string user)
        {
            var doc = new XmlDocument();
            doc.Load("users.xml");
            foreach (XmlNode node in doc.SelectNodes("//user"))
            {
                if (node.Attributes?["name"]?.Value == user)
                {
                    return Content(node.InnerText);
                }
            }
            return NotFound();
        }

        public IActionResult Hello(string name)
        {
            return Content($"<h1>Hello {HtmlEncoder.Default.Encode(name)}</h1>", "text/html");
        }

        public IActionResult Echo(string text)
        {
            return Content("You sent " + text, "text/plain");
        }

        public IHtmlContent Bio(UserProfile profile)
        {
            return new HtmlString("<p>Welcome</p>");
        }

        public IActionResult Download(string file)
        {
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/files", Path.GetFileName(file)));
            return File(bytes, "application/octet-stream");
        }

        public IActionResult Export(string name)
        {
            var root = Path.GetFullPath("/srv/exports/");
            var full = Path.GetFullPath(Path.Combine(root, name));
            if (!full.StartsWith(root, StringComparison.Ordinal))
            {
                return BadRequest();
            }
            System.IO.File.WriteAllText(full, "report");
            return Ok();
        }

        public async System.Threading.Tasks.Task<IActionResult> Preview(string url)
        {
            var uri = new Uri(url);
            if (!AllowedHosts.Contains(uri.Host))
            {
                return BadRequest();
            }
            var body = await _httpClient.GetStringAsync(uri);
            var item = await _httpClient.GetStringAsync("https://api.example.com/items/" + Uri.EscapeDataString(url));
            return Json(new { length = body.Length + item.Length });
        }

        public async System.Threading.Tasks.Task<IActionResult> Profile(string id)
        {
            var user = await _users.GetAsync(id);
            return Json(user);
        }

        public object Import(string json)
        {
            var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
            return JsonConvert.DeserializeObject<OrderDto>(json, settings);
        }

        public object Restore(string json)
        {
            return System.Text.Json.JsonSerializer.Deserialize<OrderDto>(json);
        }

        public byte[] Seal(byte[] key, byte[] nonce, byte[] data)
        {
            using var aes = new AesGcm(key, 16);
            var cipher = new byte[data.Length];
            var tag = new byte[16];
            aes.Encrypt(nonce, data, cipher, tag);
            return cipher;
        }

        public byte[] Checksum(string body)
        {
            return SHA256.HashData(Encoding.UTF8.GetBytes(body));
        }

        public string NewResetToken()
        {
            var resetToken = RandomNumberGenerator.GetHexString(32);
            return resetToken;
        }

        public int ShuffleOffset(int count)
        {
            var random = new Random();
            var offset = random.Next(count);
            return offset;
        }

        public IActionResult Login(string returnUrl)
        {
            Response.Cookies.Append("session_id", Guid.NewGuid().ToString(), new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax });
            Response.Cookies.Append("theme", "dark");
            if (Url.IsLocalUrl(returnUrl))
            {
                return Redirect(returnUrl);
            }
            return LocalRedirect("/");
        }

        public XmlDocument Parse(Stream xml)
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            var doc = new XmlDocument { XmlResolver = null };
            doc.Load(XmlReader.Create(xml, settings));
            return doc;
        }

        public object FindByName(IMongoCollection<User> users, string name)
        {
            var filter = Builders<User>.Filter.Eq(u => u.Name, name);
            return users.Find(filter).FirstOrDefault();
        }

        private static string LdapFilterEncode(string value)
        {
            var sb = new StringBuilder();
            foreach (var c in value)
            {
                sb.Append(c switch { '\\' => "\\5c", '*' => "\\2a", '(' => "\\28", ')' => "\\29", '\0' => "\\00", _ => c.ToString() });
            }
            return sb.ToString();
        }
    }
}
