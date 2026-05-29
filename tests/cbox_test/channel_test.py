import tkinter as tk

class App(tk.Frame):
    def __init__(self, master=None):
        super().__init__(master)
        self.pack()
        w = tk.Menubutton(self, text="File").pack(side="left")



if __name__ == "__main__":
    myapp = App()
    myapp.master.title("Connectivity Test")
    myapp.master.geometry("800x400")
    myapp.master.maxsize(1600, 900)

    # start the program
    myapp.mainloop()