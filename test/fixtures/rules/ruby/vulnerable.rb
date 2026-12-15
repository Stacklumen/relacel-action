require "net/http"
require "open-uri"
require "open3"
require "digest"
require "openssl"
require "yaml"

class UsersController < ApplicationController
  # ruleid: relacel.ruby.csrf-disabled.forgery-protection-skipped
  skip_before_action :verify_authenticity_token, only: [:import]

  def index
    # ruleid: relacel.ruby.sql-injection.interpolated-query
    @users = User.where("name LIKE '%#{params[:q]}%'")
    sort = params[:sort]
    # ruleid: relacel.ruby.sql-injection.request-data-in-query
    @sorted = User.order(sort)
    sql = "SELECT * FROM users WHERE email = '" + params[:email] + "'"
    # ruleid: relacel.ruby.sql-injection.request-data-in-query
    @rows = ActiveRecord::Base.connection.execute(sql)
  end

  def by_status(status)
    # ruleid: relacel.ruby.sql-injection.interpolated-query
    Order.find_by_sql("SELECT * FROM orders WHERE status = '" + status + "'")
  end

  def convert
    # ruleid: relacel.ruby.command-injection.interpolated-command
    system("convert #{params[:file]} /tmp/out.png")
    cmd = "zip -r /tmp/export.zip #{params[:dir]}"
    # ruleid: relacel.ruby.command-injection.request-data-in-command
    out, status = Open3.capture2(cmd)
    # ruleid: relacel.ruby.command-injection.request-data-in-command
    open(params[:source]).read
  end

  def disk_usage(dir)
    # ruleid: relacel.ruby.command-injection.interpolated-command
    `du -sh #{dir}`
  end

  def directory_lookup
    ldap = Net::LDAP.new(host: "ldap.example.com")
    # ruleid: relacel.ruby.ldap-injection.request-data-in-filter
    filter = Net::LDAP::Filter.construct("(uid=#{params[:username]})")
    # ruleid: relacel.ruby.ldap-injection.request-data-in-filter
    ldap.search(base: "dc=example,dc=com", filter: "(mail=#{params[:email]})")
    filter
  end

  def lookup_node
    doc = Nokogiri::XML(File.read("catalog.xml"))
    # ruleid: relacel.ruby.xpath-injection.request-data-in-xpath
    doc.xpath("//product[@sku='#{params[:sku]}']")
  end

  def bio
    # ruleid: relacel.ruby.xss.html-safe-or-raw
    @bio = "<p>#{current_user.bio}</p>".html_safe
    # ruleid: relacel.ruby.xss.html-safe-or-raw
    @note = raw(params[:note])
  end

  def homepage_link
    # ruleid: relacel.ruby.xss.request-data-in-link-href
    helpers.link_to("Website", params[:website])
  end

  def download
    # ruleid: relacel.ruby.path-traversal.request-data-in-file-path
    send_file Rails.root.join("uploads", params[:name])
    # ruleid: relacel.ruby.path-traversal.request-data-in-file-path
    data = File.read("/srv/reports/#{params[:report]}")
    data
  end

  def preview
    url = params[:url]
    # ruleid: relacel.ruby.ssrf.request-data-in-url
    body = Net::HTTP.get(URI(url))
    # ruleid: relacel.ruby.ssrf.request-data-in-url
    HTTParty.get(params[:callback])
    body
  end

  def restore
    # ruleid: relacel.ruby.deserialization.unsafe-load
    state = Marshal.load(Base64.decode64(cookies[:state]))
    # ruleid: relacel.ruby.deserialization.unsafe-load
    settings = YAML.load(params[:settings])
    [state, settings]
  end

  def seal(data, key)
    # ruleid: relacel.ruby.weak-crypto.broken-cipher
    cipher = OpenSSL::Cipher.new("des-ede3-cbc")
    # ruleid: relacel.ruby.weak-crypto.broken-cipher
    ecb = OpenSSL::Cipher::AES.new(128, :ECB)
    [cipher, ecb]
  end

  def store_password(user, password)
    # ruleid: relacel.ruby.weak-hash.weak-digest-for-secret
    user.password_digest = Digest::MD5.hexdigest(password)
    # ruleid: relacel.ruby.weak-hash.weak-digest-for-secret
    user.legacy_digest = Digest::SHA256.hexdigest(user.salt + password)
  end

  def new_reset
    # ruleid: relacel.ruby.insecure-randomness.weak-random-for-secret
    reset_token = Array.new(32) { rand(36).to_s(36) }.join
    # ruleid: relacel.ruby.insecure-randomness.weak-random-for-secret
    @otp_code = rand(100_000..999_999)
    [reset_token, @otp_code]
  end

  def after_sign_in
    # ruleid: relacel.ruby.open-redirect.request-data-in-redirect
    redirect_to params[:return_to], allow_other_host: true
  end

  def import
    xml = request.body.read
    # ruleid: relacel.ruby.xxe.entity-expansion-enabled
    doc = Nokogiri::XML(xml) { |config| config.strict.noent }
    # ruleid: relacel.ruby.xxe.entity-expansion-enabled
    other = Nokogiri::XML(xml, nil, "UTF-8", Nokogiri::XML::ParseOptions::DTDLOAD)
    [doc, other]
  end

  def calculate(formula)
    # ruleid: relacel.ruby.code-injection.eval-dynamic-string
    eval("[#{formula}].sum")
  end

  def report
    # ruleid: relacel.ruby.code-injection.request-data-chooses-method
    @report = Report.public_send(params[:kind])
    # ruleid: relacel.ruby.code-injection.request-data-chooses-method
    klass = params[:type].constantize
    klass.new
  end

  def preview_template
    # ruleid: relacel.ruby.template-injection.request-data-as-template
    render inline: params[:template]
  end

  def fetch_partner(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    # ruleid: relacel.ruby.tls-verification-disabled.verify-none
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    # ruleid: relacel.ruby.tls-verification-disabled.verify-none
    RestClient::Request.execute(method: :get, url: uri.to_s, verify_ssl: false)
  end

  def update
    @user = User.find(params[:id])
    # ruleid: relacel.ruby.mass-assignment.unfiltered-params
    @user.update(params.require(:user).permit!)
    # ruleid: relacel.ruby.mass-assignment.unfiltered-params
    Profile.create(params.to_unsafe_h)
  end
end

class PaymentGateway
  # ruleid: relacel.ruby.hardcoded-credentials.assigned-secret
  API_KEY = "zx_fake_51HxQe2kTn8aZpL"

  def client
    # ruleid: relacel.ruby.hardcoded-credentials.assigned-secret
    Stripe::Client.new(api_key: "zx_fake_51HxQe2kTn8aZpL", timeout: 5)
  end

  def signing_key
    # ruleid: relacel.ruby.hardcoded-credentials.assigned-secret
    ENV.fetch("SIGNING_SECRET", "dev-signing-secret-1234")
  end
end
