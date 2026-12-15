require "net/http"
require "open3"
require "shellwords"
require "digest"
require "openssl"
require "securerandom"
require "yaml"

class UsersController < ApplicationController
  skip_before_action :authenticate_user!, only: [:index]

  SORTABLE = %w[name created_at].freeze

  def index
    @users = User.where("name LIKE ?", "%#{User.sanitize_sql_like(params[:q].to_s)}%")
    @by_email = User.where(email: params[:email])
    sort = SORTABLE.include?(params[:sort]) ? params[:sort] : "name"
    @sorted = User.order(sort)
    id = params[:id].to_i
    @one = User.where("id = #{id}")
    @two = User.where("id = #{params[:other_id].to_i}")
    @rows = ActiveRecord::Base.connection.exec_query("SELECT * FROM users WHERE email = $1", "lookup", [params[:email]])
  end

  def by_status(status)
    Order.find_by_sql(["SELECT * FROM orders WHERE status = ?", status])
  end

  def convert
    system("convert", params[:file], "/tmp/out.png")
    out, status = Open3.capture2("zip", "-r", "/tmp/export.zip", params[:dir])
    system("uptime")
    [out, status]
  end

  def disk_usage(dir)
    safe_dir = Shellwords.escape(dir)
    [`du -sh #{safe_dir}`, `df -h #{dir.shellescape}`]
  end

  def directory_lookup
    ldap = Net::LDAP.new(host: "ldap.example.com")
    filter = Net::LDAP::Filter.eq("uid", params[:username])
    ldap.search(base: "dc=example,dc=com", filter: filter)
  end

  def lookup_node
    doc = Nokogiri::XML(File.read("catalog.xml"))
    doc.xpath("//product[@sku=$sku]", nil, sku: params[:sku])
  end

  def bio
    @bio = sanitize(current_user.bio)
    @banner = "<strong>Welcome</strong>".html_safe
    @intro = t(".intro_html").html_safe
    @data = current_user.preferences.to_json.html_safe
  end

  def homepage_link
    helpers.link_to("Profile", user_path(params[:id]))
  end

  def download
    send_file Rails.root.join("uploads", File.basename(params[:name]))
    File.read(Rails.root.join("reports", "summary.csv"))
  end

  def preview
    body = Net::HTTP.get(URI("https://api.example.com/lookup?q=#{CGI.escape(params[:q].to_s)}"))
    HTTParty.get("https://hooks.example.com/notify", query: { id: params[:id] })
    body
  end

  def restore
    state = JSON.parse(cookies[:state])
    settings = YAML.safe_load(params[:settings])
    defaults = YAML.load_file("config/settings.yml")
    [state, settings, defaults]
  end

  def seal(data, key)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = key
    cipher
  end

  def store_password(user, password, body)
    user.password_digest = BCrypt::Password.create(password)
    user.etag = Digest::MD5.hexdigest(body)
    user.checksum = Digest::SHA256.hexdigest(body)
  end

  def new_reset
    reset_token = SecureRandom.urlsafe_base64(32)
    otp_code = (0..9).to_a.sample(6, random: SecureRandom).join
    @colour = rand(5)
    [reset_token, otp_code]
  end

  def after_sign_in
    redirect_to url_from(params[:return_to]) || root_path
  end

  def back_to_tab
    redirect_to "/dashboard?tab=#{params[:tab]}"
  end

  def import
    xml = request.body.read
    Nokogiri::XML(xml) { |config| config.strict.nonet }
  end

  def calculate(values)
    values.sum
  end

  def report
    kind = %w[summary detail].include?(params[:kind]) ? params[:kind] : "summary"
    @report = Report.public_send(kind)
  end

  def preview_template
    render :preview, locals: { body: params[:template] }
  end

  def fetch_partner(uri)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = true
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    http
  end

  def update
    @user = User.find(params[:id])
    @user.update(params.require(:user).permit(:name, :email))
  end
end

class PaymentGateway
  API_KEY = ENV.fetch("STRIPE_API_KEY")

  def initialize
    @password = "changeme"
  end

  def client
    Stripe::Client.new(api_key: ENV["STRIPE_API_KEY"], timeout: 5)
  end

  def signing_key
    ENV.fetch("SIGNING_SECRET")
  end
end
