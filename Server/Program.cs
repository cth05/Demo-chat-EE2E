using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

namespace Server
{
    internal class Program
    {
        static readonly object consoleLock = new object();
        static readonly object lockObj = new object();

        static List<TcpClient> clients = new List<TcpClient>();
        const int MAX_CLIENTS = 2;

        static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;

            TcpListener server = new TcpListener(IPAddress.Any, 9000);
            server.Start();

            WriteStatus("START", "Server started on port 9000", ConsoleColor.Green);

            while (true)
            {
                TcpClient client = server.AcceptTcpClient();
                IPEndPoint remote = (IPEndPoint)client.Client.RemoteEndPoint;

                lock (lockObj)
                {
                    if (clients.Count >= MAX_CLIENTS)
                    {
                        WriteStatus("REJECT",
                            $"{remote.Address}:{remote.Port} (Server full)",
                            ConsoleColor.Red);
                        client.Close();
                        continue;
                    }

                    clients.Add(client);

                    WriteStatus("CONNECT",
                        $"{remote.Address}:{remote.Port}",
                        ConsoleColor.Green);

                    if (clients.Count == 2)
                        NotifyConnected();
                }

                new Thread(HandleClient)
                {
                    IsBackground = true
                }.Start(client);
            }
        }
        static void NotifyConnected()
        {
            byte[] msg = Encoding.UTF8.GetBytes("CONNECTED");

            foreach (var c in clients)
                c.GetStream().Write(msg, 0, msg.Length);

            WriteStatus("READY",
                "2 clients connected – start handshake",
                ConsoleColor.Green);
        }
        static void HandleClient(object obj)
        {
            TcpClient client = (TcpClient)obj;
            NetworkStream stream = client.GetStream();
            IPEndPoint remote = (IPEndPoint)client.Client.RemoteEndPoint;

            byte[] buffer = new byte[8192];

            try
            {
                int bytesRead;
                while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    WriteRelayLog(remote, bytesRead);

                    lock (lockObj)
                    {
                        foreach (var c in clients)
                        {
                            if (c != client)
                            {
                                c.GetStream().Write(buffer, 0, bytesRead);
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                WriteStatus("ERROR", ex.Message, ConsoleColor.Red);
            }
            finally
            {
                lock (lockObj)
                    clients.Remove(client);

                WriteStatus("DISCONNECT",
                    $"{remote.Address}:{remote.Port}",
                    ConsoleColor.Yellow);

                client.Close();
            }
        }
        static void WriteRelayLog(IPEndPoint remote, int bytes)
        {
            lock (consoleLock)
            {
                Console.ForegroundColor = ConsoleColor.Blue;
                Console.Write("[RELAY] ");

                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.Write($"{remote.Address}:{remote.Port} ");

                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("-> ");

                Console.ForegroundColor = ConsoleColor.White;
                Console.WriteLine($"{bytes} bytes");

                Console.ResetColor();
            }
        }

        static void WriteStatus(string tag, string text, ConsoleColor color)
        {
            lock (consoleLock)
            {
                Console.ForegroundColor = color;
                Console.Write($"[{tag}] ");

                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine(text);

                Console.ResetColor();
            }
        }
    }
}
