#!/usr/bin/env ruby
name = ARGV[0]
eval(name)
system("run #{name}")
