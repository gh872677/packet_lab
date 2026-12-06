#!/usr/bin/env ruby
# Безопасная основа для лабораторного SYN-сканера.
# Сейчас только формирует план и ничего не отправляет по сети.

require 'ipaddr'
require 'optparse'
require 'socket'

class SynScanPlan
	ALLOWED_NETWORKS = %w[
        192.168.0.0/24
		10.0.0.0/8
		172.16.0.0/12
		192.168.0.0/16
		127.0.0.0/8
		169.254.0.0/16
	].map { |cidr| IPAddr.new(cidr) }.freeze

	MAX_HOSTS = 256
	MAX_PORTS = 1024

	def initialize(target, port_spec)
		network = IPAddr.new(target)
		raise ArgumentError, 'Поддерживается только IPv4' unless network.ipv4?

		range = network.to_range
        hosts_count = range.end.to_i - range.begin.to_i + 1
		raise ArgumentError, "Сеть превышает лимит в #{MAX_HOSTS} адресов" if hosts_count > MAX_HOSTS
		unless range.all? { |ip| ALLOWED_NETWORKS.any? { |allowed| allowed.include?(ip) } }
			raise ArgumentError, 'Цель должна находиться в loopback, частной или link-local IPv4-сети'
		end

		@hosts = range.map(&:to_s)
		@ports = parse_ports(port_spec)
	end

	def print_plan
		puts 'Режим предварительного просмотра: пакеты не отправляются.'
		@hosts.each do |host|
			@ports.each { |port| puts "SYN-проверка запланирована: #{host}:#{port}" }
		end
	end

	private

	def parse_ports(spec)
		ports = spec.split(',').flat_map do |item|
			if item.include?('-')
				first, last = item.split('-', 2).map { |value| Integer(value, 10) }
				raise ArgumentError, "Неверный диапазон портов: #{item}" if first > last
				(first..last).to_a
			else
				[Integer(item, 10)]
			end
		end.uniq

		raise ArgumentError, 'Нужно указать от 1 до 1024 портов' if ports.empty? || ports.length > MAX_PORTS
		raise ArgumentError, 'Номер порта должен быть в диапазоне 1..65535' unless ports.all? { |port| (1..65_535).cover?(port) }

		ports.sort
	end
end

if $PROGRAM_NAME == __FILE__
	options = { ports: '22,80,443' }
	cli = OptionParser.new do |opts|
		opts.banner = 'Использование: ruby syn.rb --target 192.168.1.10/32 [--ports 22,80,443]'
		opts.on('-t', '--target CIDR', 'Лабораторный IPv4-адрес или CIDR') { |value| options[:target] = value }
		opts.on('-p', '--ports LIST', 'Порты и диапазоны, например 22,80,8000-8010') { |value| options[:ports] = value }
	end

	begin
		cli.parse!
		raise OptionParser::MissingArgument, '--target' unless options[:target]

		SynScanPlan.new(options[:target], options[:ports]).print_plan
	rescue OptionParser::ParseError, IPAddr::InvalidAddressError, ArgumentError => error
		warn "Ошибка: #{error.message}"
		warn cli
		exit 2
	end
    def scan(ports)
        Socket.new(Socket::RAW, Socket::AF_INET, Socket::IPPROTO_TCP).tap do |socket|
            ports.each do |port|
                socket.connect(Socket.sockaddr_in(port, '127.0.0.1'))
            end
        end
    end
    def probe_local_port(port, timeout: 1)
        port = Integer(port)
        raise ArgumentError, 'Номер порта должен быть в диапазоне 1..65535' unless (1..65_535).cover?(port)
        Socket.tcp('127.0.0.1', port, connect_timeout: timeout) { :open }
    rescue Errno::ECONNREFUSED
        :closed
    rescue Errno::ETIMEDOUT
        :timeout
    end
    def scan_local_ports(ports, timeout: 1)
        ports.each_with_object({}) do |port, results|
            results[port] = probe_local_port(port, timeout: timeout)
        end
    end
end
