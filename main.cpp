#include <openssl/evp.h>
#include <openssl/pem.h>
#include <boost/beast/core.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/detail/frame.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/strand.hpp>
#include <iostream>
#include <string>
#include <thread>
#include <future>
#include <WAProto.pb.h>

namespace beast = boost::beast;         // from <boost/beast.hpp>
namespace http = beast::http;           // from <boost/beast/http.hpp>
namespace websocket = beast::websocket; // from <boost/beast/websocket.hpp>
namespace net = boost::asio;            // from <boost/asio.hpp>
namespace ssl = boost::asio::ssl;       // from <boost/asio/ssl.hpp>
using tcp = boost::asio::ip::tcp;       // from <boost/asio/ip/tcp.hpp>
using namespace proto;

struct KeyPair {
    std::vector<uint8_t> Public;
    std::vector<uint8_t> Private;
};

KeyPair GenerateKeyPair() {
    KeyPair key_pair;

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!pctx) {
        throw std::runtime_error("Failed to create context");
    }

    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("Failed to initialize keygen");
    }

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("Failed to generate key pair");
    }

    EVP_PKEY_CTX_free(pctx);

    // Extract public key
    size_t pub_len = 0;
    EVP_PKEY_get_raw_public_key(pkey, NULL, &pub_len);
    key_pair.Public.resize(pub_len);
    EVP_PKEY_get_raw_public_key(pkey, key_pair.Public.data(), &pub_len);

    // Extract private key
    size_t priv_len = 0;
    EVP_PKEY_get_raw_private_key(pkey, NULL, &priv_len);
    key_pair.Private.resize(priv_len);
    EVP_PKEY_get_raw_private_key(pkey, key_pair.Private.data(), &priv_len);

    EVP_PKEY_free(pkey);

    return key_pair;
}

class WebSocketClient
{
public:
    WebSocketClient()
        : ctx_(ssl::context::sslv23_client), ws_(ioc_, ctx_), keepAliveToken_(false)
    {
        ctx_.set_default_verify_paths();
    }

    void MakeSocket()
    {
        ws_.binary(true);
        ws_.next_layer().set_verify_mode(ssl::verify_peer);
        ws_.next_layer().set_verify_callback(ssl::rfc2818_verification("web.whatsapp.com"));
        ws_.set_option(websocket::stream_base::decorator(

            [](websocket::request_type& req){
                req.set(http::field::host, "web.whatsapp.com");
                req.set(http::field::origin, "https://web.whatsapp.com");
                req.set(http::field::sec_websocket_extensions, "permessage-deflate; client_max_window_bits");
            }));
        std::cout << "Socket created and options set." << std::endl;
    }

    void Connect()
    {
        std::thread(&WebSocketClient::ReceivingHandler, this).detach();
        std::cout << "Connection thread started." << std::endl;
    }

    void Disconnect()
    {
        if (ws_.is_open())
        {
            beast::error_code ec;
            ws_.close(websocket::close_code::normal, ec);
            if (ec)
            {
                std::cerr << "Close failed: " << ec.message() << std::endl;
            }
            else
            {
                std::cout << "Successfully disconnected." << std::endl;
            }
        }
        keepAliveToken_ = true;
    }

    void Send(std::vector<uint8_t> data)
    {
        if (!ws_.is_open())
        {
            throw std::runtime_error("Cannot send data if not connected");
        }
        ws_.write(net::buffer(data));

        std::cout << "Message sent\n";
    }

    void StartKeepAliveRequest()
    {
        keepAliveToken_ = false;
        keepAliveThread_ = std::thread(&WebSocketClient::KeepAliveHandler, this);
        keepAliveThread_.detach();
        std::cout << "Keep-alive thread started." << std::endl;
    }
    void Receive()
        {
            beast::flat_buffer buffer;
            ws_.read(buffer);
            std::cout << "Received message: " << beast::buffers_to_string(buffer.data()) << std::endl;
        }

private:
    void ReceivingHandler()
    {
        try
        {
            tcp::resolver resolver{ioc_};
            auto const results = resolver.resolve("web.whatsapp.com", "443");
            auto ep = net::connect(ws_.next_layer().next_layer(), results);
            ws_.next_layer().handshake(ssl::stream_base::client);

            if (!SSL_set_tlsext_host_name(ws_.next_layer().native_handle(), "web.whatsapp.com"))
            {
                beast::error_code ec{static_cast<int>(::ERR_get_error()), net::error::get_ssl_category()};
                throw beast::system_error{ec};
            }

            ws_.handshake("web.whatsapp.com", "/ws/chat");
            std::cout << "Successfully connected to wss://web.whatsapp.com/ws/chat" << std::endl;

            KeyPair key_pair = GenerateKeyPair();
                    HandshakeMessage message;
                    message.mutable_clienthello()->set_ephemeral(key_pair.Public.data(), key_pair.Public.size());

                    std::string serialized_message;
                    message.SerializeToString(&serialized_message);
                    std::vector<uint8_t> init(serialized_message.begin(), serialized_message.end());

                    Send(init);

                Receive();

        }
        catch (const std::exception& e)
        {
            std::cerr << "Error: " << e.what() << std::endl;
        }
    }

    void KeepAliveHandler()
    {
        auto lastReceived = std::chrono::steady_clock::now();
        const int keepAliveIntervalMs = 30000;

        std::this_thread::sleep_for(std::chrono::milliseconds(keepAliveIntervalMs));

        while (!keepAliveToken_)
        {
            auto now = std::chrono::steady_clock::now();
            auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastReceived).count();

            if (diff > keepAliveIntervalMs + 5000)
            {
                std::cerr << "Connection was lost" << std::endl;
                Disconnect();
                continue;
            }

            try
            {
                std::string keepAliveMessage = "<iq id='23194.40440-6' to='@s.whatsapp.net' type='get' xmlns='w:p'>\n\t<ping/><iq>";
                //Send(keepAliveMessage);
                lastReceived = std::chrono::steady_clock::now();
                std::this_thread::sleep_for(std::chrono::milliseconds(keepAliveIntervalMs));
            }
            catch (const std::exception& ex)
            {
                std::cerr << "Error in sending keep alive: " << ex.what() << std::endl;
            }
        }
    }

    std::vector<uint8_t> ReadBytes(int size)
    {
        std::vector<uint8_t> buffer(size);
        beast::flat_buffer temp_buffer;
        int received = 0;

        while (received < size)
        {
            ws_.read(temp_buffer);
            auto data = temp_buffer.data();
            auto n = boost::asio::buffer_copy(boost::asio::buffer(buffer.data() + received, size - received), data);
            received += n;
            temp_buffer.consume(n);
        }

        std::cout << "Read " << received << " bytes." << std::endl;
        for (auto byte : buffer) {
                    std::cout << std::hex << static_cast<int>(byte);
                }
        return buffer;
    }

    void EmitReceivedData(const std::vector<uint8_t>& data)
    {
        std::cout << "Received data: ";
        for (auto byte : data)
        {
            std::cout << std::hex << static_cast<int>(byte) << " ";
        }
        std::cout << std::dec << std::endl;
    }

    net::io_context ioc_;
    ssl::context ctx_;
    websocket::stream<beast::ssl_stream<tcp::socket>> ws_;
    std::atomic<bool> keepAliveToken_;
    std::thread keepAliveThread_;
};



int main() {
    WebSocketClient client;

    client.MakeSocket();
    client.Connect();

    while(true){}
    return 0;
}
